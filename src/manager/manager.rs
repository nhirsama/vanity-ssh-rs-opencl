use crate::core::file_io::save_keypair_to_files;
use crate::core::keypair::KeyPair;
use crate::core::pattern::PatternSet;
use crate::manager::ntfy::send_ntfy;
use crate::worker::{MatchPredicate, spawn_worker_threads};
use humantime::format_duration;
use num_format::{Locale, ToFormattedString};
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub enum ManagerError {
    Runtime(String),
    Io(io::Error),
    Notify(reqwest::Error),
}

impl fmt::Display for ManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(msg) => write!(f, "{msg}"),
            Self::Io(err) => write!(f, "{err}"),
            Self::Notify(err) => write!(f, "failed to send ntfy notification: {err}"),
        }
    }
}

impl std::error::Error for ManagerError {}

impl From<io::Error> for ManagerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<reqwest::Error> for ManagerError {
    fn from(value: reqwest::Error) -> Self {
        Self::Notify(value)
    }
}

pub fn run_cpu_search(
    n_threads: usize,
    pattern_set: Arc<PatternSet>,
    ntfy_topic: Option<&str>,
) -> Result<(), ManagerError> {
    let start = Instant::now();
    let (tx, rx) = channel();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let total_attempts = Arc::new(AtomicU64::new(0));
    let patterns_label = pattern_set.patterns_display();
    let expected = expected_attempts_for_pattern_set(&pattern_set);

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
                let attempts = total_attempts.load(Ordering::Relaxed);
                print_progress_line(start, attempts, expected);
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(ManagerError::Runtime(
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

    persist_and_report_match(
        &pattern_set,
        &hit.key_pair,
        hit.attempts,
        start.elapsed(),
        ntfy_topic,
    )
}

pub fn persist_and_report_match(
    pattern_set: &PatternSet,
    key_pair: &KeyPair,
    attempts: u64,
    elapsed: Duration,
    ntfy_topic: Option<&str>,
) -> Result<(), ManagerError> {
    let matched_label = pattern_set
        .first_match_label_for_public_key_bytes(&key_pair.public_key.to_bytes())
        .unwrap_or_else(|| "match".to_string());

    let filename = output_filename(&matched_label);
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
        send_ntfy(topic, &message)?;
    }

    Ok(())
}

pub fn print_progress_line(start: Instant, attempts: u64, expected_attempts: Option<f64>) {
    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 {
        attempts as f64 / secs
    } else {
        0.0
    };

    print!(
        "\rElapsed: {} | attempts={} | rate={:.0} keys/s | est. {}",
        format_duration(elapsed),
        attempts.to_formatted_string(&Locale::en),
        rate,
        format_eta_from_expected(expected_attempts, rate)
    );
    let _ = io::stdout().flush();
}

pub fn print_expectation_banner(expected_attempts: Option<f64>) {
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

pub fn expected_attempts_for_pattern_set(pattern_set: &PatternSet) -> Option<f64> {
    pattern_set
        .opencl_suffix_bytes()
        .and_then(|suffix| expected_attempts_from_suffix_len(suffix.len()))
}

pub fn expected_attempts_from_suffix_len(suffix_len: usize) -> Option<f64> {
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
