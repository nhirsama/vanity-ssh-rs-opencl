use clap::Parser;
use num_cpus;
use num_format::{Locale, ToFormattedString};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    print_expectation_banner(&suffix);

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

fn print_expectation_banner(suffix: &str) {
    let expected = expected_attempts(suffix);
    let expected_display = if expected.is_finite() && expected <= u64::MAX as f64 {
        (expected as u64).to_formatted_string(&Locale::en)
    } else {
        "∞".to_string()
    };
    println!(
        "Target suffix '{}' (len={}): expected attempts ~ {}",
        suffix,
        suffix.len(),
        expected_display
    );
}

fn expected_attempts(suffix: &str) -> f64 {
    64f64.powi(suffix.len() as i32)
}

fn format_eta(expected_attempts: f64, rate: f64) -> String {
    if rate <= 0.0 || !expected_attempts.is_finite() {
        return "unknown".to_string();
    }
    let seconds = expected_attempts / rate;
    if !seconds.is_finite() || seconds > 31_536_000_000.0 {
        return "very long".to_string();
    }
    humantime::format_duration(Duration::from_secs_f64(seconds)).to_string()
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

    let opencl_batch_size = std::env::var("VANITY_OPENCL_BATCH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v >= 131_072)
        .unwrap_or(1_048_576);
    let keys_per_thread = std::env::var("VANITY_OPENCL_KEYS_PER_THREAD")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(4);
    let local_work_size = std::env::var("VANITY_OPENCL_LWS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0);
    let mut generator = OpenClEd25519Generator::new(
        opencl_batch_size,
        matcher.suffix_bytes(),
        keys_per_thread,
        local_work_size,
    )?;
    let mut attempts = 0u64;
    let start = Instant::now();
    let mut last_progress = start;
    let expected = expected_attempts(&suffix);

    println!(
        "Using OpenCL full-GPU mode. Searching for SSH public key base64 suffix '{}' (batch={}, kpt={}).",
        suffix, opencl_batch_size, keys_per_thread
    );
    if let Some(lws) = local_work_size {
        println!("OpenCL local work size: {}", lws);
    }
    print_expectation_banner(&suffix);

    loop {
        let hit = generator.find_match_in_next_batch()?;
        attempts += opencl_batch_size as u64;

        if let Some((private_bytes, public_bytes)) = hit {
            let mut secret_key = ed25519_dalek::SecretKey::default();
            secret_key.copy_from_slice(&private_bytes);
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
                "\rProgress: attempts={} | rate={:.0} keys/s | est. {}",
                attempts.to_formatted_string(&Locale::en),
                rate,
                format_eta(expected, rate)
            );
            let _ = io::stdout().flush();
            last_progress = now;
        }
    }

    Ok(())
}
