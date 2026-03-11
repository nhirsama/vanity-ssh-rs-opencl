use clap::Parser;
use num_cpus;
use rayon::prelude::*;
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
use core::keypair::KeyPair;
use core::pattern::SuffixMatcher;
use curve25519_dalek::edwards::CompressedEdwardsY;
use gpu::opencl::{OpenClEd25519Generator, list_gpu_devices};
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
    _n_threads: usize,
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

    const OPENCL_BATCH_SIZE: usize = 65536;
    let mut generator = OpenClEd25519Generator::new(OPENCL_BATCH_SIZE)?;
    let mut private_batch = vec![0u8; OPENCL_BATCH_SIZE * 32];
    let mut public_batch = vec![0u8; OPENCL_BATCH_SIZE * 32];
    let mut attempts = 0u64;
    let start = Instant::now();
    let mut last_progress = start;

    println!(
        "Using OpenCL-assisted mode. Searching for SSH public key base64 suffix '{}'.",
        suffix
    );

    loop {
        generator.generate_batch(&mut private_batch, &mut public_batch)?;
        attempts += OPENCL_BATCH_SIZE as u64;
        let hit_index = public_batch
            .par_chunks_exact(32)
            .position_any(|pk| matcher.is_match_public_key_bytes(pk.try_into().unwrap()));

        if let Some(idx) = hit_index {
            let sk_begin = idx * 32;
            let sk_end = sk_begin + 32;
            let pk_begin = idx * 32;
            let pk_end = pk_begin + 32;
            let mut secret_key = ed25519_dalek::SecretKey::default();
            secret_key.copy_from_slice(&private_batch[sk_begin..sk_end]);
            let public_bytes: [u8; 32] = public_batch[pk_begin..pk_end]
                .try_into()
                .map_err(|_| "invalid public key bytes".to_string())?;
            let key_pair = KeyPair {
                secret_key,
                public_key: CompressedEdwardsY(public_bytes),
            };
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
