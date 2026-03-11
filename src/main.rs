use clap::Parser;
use num_cpus;
use rayon::ThreadPoolBuilder;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

mod cli;
mod core;
mod gpu;
mod worker;

use cli::{Args, args::Backend};
use core::file_io::save_keypair_to_files;
use core::keypair::find_keypair_from_secret_bytes_batch_parallel;
use core::pattern::SuffixMatcher;
use gpu::opencl::{OpenClSeedGenerator, list_gpu_devices};
use worker::spawn_worker_threads;

fn main() {
    let args = Args::parse();
    let n_threads = args.threads.unwrap_or_else(num_cpus::get_physical);

    let matcher = match SuffixMatcher::new(&args.suffix) {
        Ok(matcher) => Arc::new(matcher),
        Err(err) => {
            eprintln!("Invalid suffix '{}': {}", args.suffix, err);
            std::process::exit(2);
        }
    };

    match args.backend {
        Backend::Cpu => find_matching_key(n_threads, args.suffix, matcher),
        Backend::Opencl => {
            if let Err(err) =
                find_matching_key_opencl(n_threads, args.suffix.clone(), Arc::clone(&matcher))
            {
                eprintln!("OpenCL backend unavailable: {err}");
                eprintln!("Falling back to CPU backend.");
                find_matching_key(n_threads, args.suffix, matcher);
            }
        }
    }
}

fn find_matching_key(n_threads: usize, suffix: String, matcher: Arc<SuffixMatcher>) {
    let start = Instant::now();
    let (tx, rx) = channel();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let total_attempts = Arc::new(AtomicU64::new(0));

    println!(
        "Using {} threads. Searching for SSH public key base64 suffix '{}'.",
        n_threads, suffix
    );

    let handles = spawn_worker_threads(
        n_threads,
        tx,
        Arc::clone(&stop_flag),
        Arc::clone(&total_attempts),
        Arc::clone(&matcher),
    );

    let progress_interval = std::time::Duration::from_secs(1);
    let hit = loop {
        match rx.recv_timeout(progress_interval) {
            Ok(hit) => break hit,
            Err(RecvTimeoutError::Timeout) => {
                print_progress(start, &total_attempts);
            }
            Err(RecvTimeoutError::Disconnected) => {
                eprintln!("Workers exited before finding a match");
                std::process::exit(1);
            }
        }
    };
    stop_flag.store(true, Ordering::Relaxed);
    println!();

    for handle in handles {
        let _ = handle.join();
    }

    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 {
        hit.attempts as f64 / secs
    } else {
        0.0
    };

    let filename = output_filename(&suffix);
    save_keypair_to_files(&hit.key_pair, &filename).expect("failed to save keypair");

    println!("Found match after {} attempts.", hit.attempts);
    println!("Elapsed: {:.3}s | Rate: {:.0} keys/sec", secs, rate);
    println!("Saved to out/{} and out/{}.pub", filename, filename);
}

fn print_progress(start: Instant, total_attempts: &AtomicU64) {
    let attempts = total_attempts.load(Ordering::Relaxed);
    let secs = start.elapsed().as_secs_f64();
    let rate = if secs > 0.0 {
        attempts as f64 / secs
    } else {
        0.0
    };
    print!(
        "\rProgress: attempts={} | rate={:.0} keys/s",
        attempts, rate
    );
    let _ = io::stdout().flush();
}

fn output_filename(suffix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before UNIX_EPOCH")
        .as_secs();
    let normalized: String = suffix
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect();
    format!("suffix_{}_{}", normalized, ts)
}

fn find_matching_key_opencl(
    n_threads: usize,
    suffix: String,
    matcher: Arc<SuffixMatcher>,
) -> Result<(), String> {
    let devices = list_gpu_devices()?;
    if devices.is_empty() {
        return Err("no OpenCL GPU devices found".to_string());
    }

    println!("OpenCL GPU devices:");
    for (idx, dev) in devices.iter().enumerate() {
        println!(
            "  [{}] {} | {} | {}",
            idx, dev.name, dev.vendor, dev.version
        );
    }

    const OPENCL_BATCH_SIZE: usize = 32768;
    let mut seed_generator = OpenClSeedGenerator::new(OPENCL_BATCH_SIZE)?;
    let mut batch_a = vec![0u8; OPENCL_BATCH_SIZE * 32];
    let mut batch_b = vec![0u8; OPENCL_BATCH_SIZE * 32];
    let pool = ThreadPoolBuilder::new()
        .num_threads(n_threads)
        .build()
        .map_err(|e| format!("failed to build worker pool: {e}"))?;
    let splits = n_threads.max(1);
    let mut counter_base = 0u64;
    let mut attempts = 0u64;
    let start = Instant::now();
    let mut last_progress = start;

    println!(
        "Using OpenCL-assisted mode. Searching for SSH public key base64 suffix '{}'.",
        suffix
    );

    let first_read = seed_generator.enqueue_seed_batch_read(0, counter_base, &mut batch_a, &[])?;
    first_read
        .wait()
        .map_err(|e| format!("failed waiting for OpenCL read: {e}"))?;
    counter_base = counter_base.wrapping_add(OPENCL_BATCH_SIZE as u64);
    let mut current_buffer_index = 0usize;

    loop {
        let (current_batch, next_batch) = if current_buffer_index == 0 {
            (&batch_a, &mut batch_b)
        } else {
            (&batch_b, &mut batch_a)
        };

        let next_buffer_index = 1usize - current_buffer_index;
        let next_read = seed_generator.enqueue_seed_batch_read(
            next_buffer_index,
            counter_base,
            next_batch,
            &[],
        )?;
        counter_base = counter_base.wrapping_add(OPENCL_BATCH_SIZE as u64);

        let hit = pool.install(|| {
            find_keypair_from_secret_bytes_batch_parallel(current_batch, splits, &|bytes| {
                matcher.is_match_public_key_bytes(bytes)
            })
        });
        attempts += OPENCL_BATCH_SIZE as u64;

        if let Some(key_pair) = hit {
            let elapsed = start.elapsed();
            let secs = elapsed.as_secs_f64();
            let rate = if secs > 0.0 {
                attempts as f64 / secs
            } else {
                0.0
            };
            let filename = output_filename(&suffix);
            save_keypair_to_files(&key_pair, &filename).expect("failed to save keypair");
            println!();
            println!("Found match after {} attempts.", attempts);
            println!("Elapsed: {:.3}s | Rate: {:.0} keys/sec", secs, rate);
            println!("Saved to out/{} and out/{}.pub", filename, filename);
            break;
        }

        next_read
            .wait()
            .map_err(|e| format!("failed waiting for OpenCL read: {e}"))?;
        current_buffer_index = next_buffer_index;

        let now = Instant::now();
        if now.duration_since(last_progress).as_secs() >= 1 {
            let secs = start.elapsed().as_secs_f64();
            let rate = if secs > 0.0 {
                attempts as f64 / secs
            } else {
                0.0
            };
            print!(
                "\rProgress: attempts={} | rate={:.0} keys/s",
                attempts, rate
            );
            let _ = io::stdout().flush();
            last_progress = now;
        }
    }

    Ok(())
}
