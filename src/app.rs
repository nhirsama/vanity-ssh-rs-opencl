use crate::cli::{Args, Backend};
use crate::core::file_io::save_keypair_to_files;
use crate::core::keypair::KeyPair;
use crate::core::pattern::PatternSet;
use crate::gpu::opencl::{OpenClEd25519Generator, list_gpu_devices};
use crate::notify::send_ntfy;
use crate::worker::{MatchPredicate, spawn_worker_threads};
use curve25519_dalek::edwards::CompressedEdwardsY;
use humantime::format_duration;
use num_format::{Locale, ToFormattedString};
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub enum AppError {
    InvalidInput(String),
    Runtime(String),
    Io(io::Error),
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidInput(_) => 2,
            Self::Runtime(_) | Self::Io(_) => 1,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "{msg}"),
            Self::Runtime(msg) => write!(f, "{msg}"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<io::Error> for AppError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub fn run(args: Args) -> Result<(), AppError> {
    let n_threads = args
        .threads
        .unwrap_or_else(num_cpus::get_physical)
        .max(1usize);
    let pattern_set = Arc::new(
        PatternSet::new(&args.patterns).map_err(|err| AppError::InvalidInput(err.to_string()))?,
    );

    match args.backend {
        Backend::Cpu => {
            find_matching_key_cpu(n_threads, Arc::clone(&pattern_set), args.ntfy.as_deref())
        }
        Backend::Opencl => {
            if let Some(suffix_bytes) = pattern_set.opencl_suffix_bytes() {
                match find_matching_key_opencl(
                    Arc::clone(&pattern_set),
                    suffix_bytes,
                    args.ntfy.as_deref(),
                ) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        eprintln!("OpenCL backend unavailable: {err}");
                        eprintln!("Falling back to CPU backend.");
                        find_matching_key_cpu(n_threads, pattern_set, args.ntfy.as_deref())
                    }
                }
            } else {
                eprintln!(
                    "OpenCL fast path currently supports exactly one plain base64 suffix with length 1..=6."
                );
                eprintln!("Falling back to CPU backend for the provided patterns.");
                find_matching_key_cpu(n_threads, pattern_set, args.ntfy.as_deref())
            }
        }
    }
}

fn find_matching_key_cpu(
    n_threads: usize,
    pattern_set: Arc<PatternSet>,
    ntfy_topic: Option<&str>,
) -> Result<(), AppError> {
    let start = Instant::now();
    let (tx, rx) = channel();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let total_attempts = Arc::new(AtomicU64::new(0));
    let patterns_label = pattern_set.patterns_display();
    let expected = expected_attempts_for_progress(&pattern_set);

    println!(
        "Using {} threads. Searching for patterns: {}",
        n_threads, patterns_label
    );
    print_expectation_banner(expected);

    let predicate_patterns = Arc::clone(&pattern_set);
    let predicate: Arc<MatchPredicate> =
        Arc::new(move |bytes| predicate_patterns.matches_public_key_bytes(bytes));

    let handles = spawn_worker_threads(
        n_threads,
        tx,
        Arc::clone(&stop_flag),
        Arc::clone(&total_attempts),
        predicate,
    );

    let progress_interval = Duration::from_secs(1);
    let hit = loop {
        match rx.recv_timeout(progress_interval) {
            Ok(hit) => break hit,
            Err(RecvTimeoutError::Timeout) => {
                print_progress(start, expected, &total_attempts);
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(AppError::Runtime(
                    "Workers exited before finding a match".to_string(),
                ));
            }
        }
    };
    stop_flag.store(true, Ordering::Relaxed);
    println!();

    for handle in handles {
        let _ = handle.join();
    }

    let matched_label = pattern_set
        .first_match_label_for_public_key_bytes(&hit.key_pair.public_key.to_bytes())
        .unwrap_or_else(|| "match".to_string());

    persist_and_report(
        &matched_label,
        &hit.key_pair,
        hit.attempts,
        start.elapsed(),
        ntfy_topic,
    )
}

fn find_matching_key_opencl(
    pattern_set: Arc<PatternSet>,
    suffix_bytes: &[u8],
    ntfy_topic: Option<&str>,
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
        suffix_bytes,
        keys_per_thread,
        local_work_size,
    )?;
    let mut attempts = 0u64;
    let start = Instant::now();
    let mut last_progress = start;
    let expected = expected_attempts_from_suffix_len(suffix_bytes.len());
    let patterns_label = pattern_set.patterns_display();

    println!(
        "Using OpenCL full-GPU mode. Searching for patterns: {} (batch={}, kpt={}).",
        patterns_label, opencl_batch_size, keys_per_thread
    );
    if let Some(lws) = local_work_size {
        println!("OpenCL local work size: {}", lws);
    }
    print_expectation_banner(expected);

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
            println!();

            let matched_label = pattern_set
                .first_match_label_for_public_key_bytes(&public_bytes)
                .unwrap_or_else(|| "match".to_string());

            persist_and_report(
                &matched_label,
                &key_pair,
                attempts,
                start.elapsed(),
                ntfy_topic,
            )
            .map_err(|err| err.to_string())?;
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
                "\rElapsed: {} | attempts={} | rate={:.0} keys/s | est. {}",
                format_duration(start.elapsed()),
                attempts.to_formatted_string(&Locale::en),
                rate,
                format_eta_from_expected(expected, rate)
            );
            let _ = io::stdout().flush();
            last_progress = now;
        }
    }

    Ok(())
}

fn persist_and_report(
    matched_label: &str,
    key_pair: &KeyPair,
    attempts: u64,
    elapsed: Duration,
    ntfy_topic: Option<&str>,
) -> Result<(), AppError> {
    let filename = output_filename(matched_label);
    save_keypair_to_files(key_pair, &filename)?;

    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 {
        attempts as f64 / secs
    } else {
        0.0
    };

    println!(
        "Found match '{}' after {} attempts.",
        matched_label,
        attempts.to_formatted_string(&Locale::en)
    );
    println!("Elapsed: {:.3}s | Rate: {:.0} keys/sec", secs, rate);
    println!("Saved to out/{} and out/{}.pub", filename, filename);

    if let Some(topic) = ntfy_topic {
        let message = format!(
            "vanity-ssh-rs found a key for pattern '{}' after {} attempts.",
            matched_label,
            attempts.to_formatted_string(&Locale::en)
        );
        send_ntfy(topic, &message)
            .map_err(|err| AppError::Runtime(format!("failed to send ntfy notification: {err}")))?;
    }

    Ok(())
}

fn print_progress(start: Instant, expected_attempts: Option<f64>, total_attempts: &AtomicU64) {
    let attempts = total_attempts.load(Ordering::Relaxed);
    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 {
        attempts as f64 / secs
    } else {
        0.0
    };
    let eta = match expected_attempts {
        Some(expected) => format_eta_from_expected(Some(expected), rate),
        None => "unknown".to_string(),
    };
    print!(
        "\rElapsed: {} | attempts={} | rate={:.0} keys/s | est. {}",
        format_duration(elapsed),
        attempts.to_formatted_string(&Locale::en),
        rate,
        eta
    );
    let _ = io::stdout().flush();
}

fn print_expectation_banner(expected_attempts: Option<f64>) {
    if let Some(expected) = expected_attempts {
        let expected_display = if expected.is_finite() && expected <= u64::MAX as f64 {
            (expected as u64).to_formatted_string(&Locale::en)
        } else {
            "∞".to_string()
        };
        println!("Expected attempts ~ {}", expected_display);
    } else {
        println!("Expected attempts: unknown (regex or mixed pattern set)");
    }
}

fn expected_attempts_for_progress(pattern_set: &PatternSet) -> Option<f64> {
    pattern_set
        .opencl_suffix_bytes()
        .and_then(|suffix| expected_attempts_from_suffix_len(suffix.len()))
}

fn expected_attempts_from_suffix_len(suffix_len: usize) -> Option<f64> {
    if suffix_len == 0 {
        return None;
    }
    Some(64f64.powi(suffix_len as i32))
}

fn format_eta_from_expected(expected_attempts: Option<f64>, rate: f64) -> String {
    let Some(expected_attempts) = expected_attempts else {
        return "unknown".to_string();
    };
    if rate <= 0.0 || !expected_attempts.is_finite() {
        return "unknown".to_string();
    }
    let seconds = expected_attempts / rate;
    if !seconds.is_finite() || seconds > 31_536_000_000.0 {
        return "very long".to_string();
    }
    format_duration(Duration::from_secs_f64(seconds)).to_string()
}

fn output_filename(label: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before UNIX_EPOCH")
        .as_secs();
    let normalized: String = label
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect();
    format!("pattern_{}_{}", normalized, ts)
}
