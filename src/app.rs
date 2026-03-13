use crate::cli::{Args, Backend};
use crate::core::keypair::KeyPair;
use crate::core::pattern::PatternSet;
use crate::gpu::opencl::{OpenClEd25519Generator, list_gpu_devices};
use crate::manager::{
    ManagerError, expected_attempts_from_suffix_len, persist_and_report_match,
    print_expectation_banner, print_progress_line, run_cpu_search,
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Instant;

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

impl From<ManagerError> for AppError {
    fn from(value: ManagerError) -> Self {
        match value {
            ManagerError::Runtime(msg) => Self::Runtime(msg),
            ManagerError::Io(err) => Self::Io(err),
            ManagerError::Notify(err) => {
                Self::Runtime(format!("failed to send ntfy notification: {err}"))
            }
        }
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
        Backend::Cpu => run_cpu_search(n_threads, Arc::clone(&pattern_set), args.ntfy.as_deref())
            .map_err(Into::into),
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
                        run_cpu_search(n_threads, pattern_set, args.ntfy.as_deref())
                            .map_err(Into::into)
                    }
                }
            } else {
                eprintln!(
                    "OpenCL fast path currently supports exactly one plain base64 suffix with length 1..=6."
                );
                eprintln!("Falling back to CPU backend for the provided patterns.");
                run_cpu_search(n_threads, pattern_set, args.ntfy.as_deref()).map_err(Into::into)
            }
        }
    }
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

            persist_and_report_match(
                &pattern_set,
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
            print_progress_line(start, attempts, expected);
            last_progress = now;
        }
    }

    Ok(())
}
