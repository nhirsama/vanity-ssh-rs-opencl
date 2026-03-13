use crate::core::file_io::save_keypair_to_files;
use crate::core::keypair::KeyPair;
use crate::core::pattern::{Pattern, PatternSet};
use crate::manager::ntfy::notify;
use crate::worker::message::WorkerMessage;
use humantime::format_duration;
use num_format::{Locale, ToFormattedString};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const RATE_WINDOW: Duration = Duration::from_secs(1);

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

struct ManagerState {
    total_attempts: u64,
    pattern_key_pairs: HashMap<Pattern, Vec<KeyPair>>,
    attempt_history: VecDeque<(Instant, u64)>,
    attempt_history_total: u64,
}

impl ManagerState {
    fn new() -> Self {
        Self {
            total_attempts: 0,
            pattern_key_pairs: HashMap::new(),
            attempt_history: VecDeque::new(),
            attempt_history_total: 0,
        }
    }

    fn update_attempts(&mut self, attempts: u64, timestamp: Instant) {
        self.total_attempts += attempts;
        self.attempt_history.push_back((timestamp, attempts));
        self.attempt_history_total += attempts;
        self.prune_attempt_history(timestamp);
    }

    fn add_key_pair(&mut self, pattern: Pattern, key_pair: KeyPair) {
        self.pattern_key_pairs
            .entry(pattern)
            .or_default()
            .push(key_pair);
    }

    fn get_pattern_hits(&self, pattern: &Pattern) -> usize {
        self.pattern_key_pairs
            .get(pattern)
            .map_or(0, std::vec::Vec::len)
    }

    fn prune_attempt_history(&mut self, timestamp: Instant) {
        while let Some(&(time, attempts)) = self.attempt_history.front() {
            if timestamp.duration_since(time) > RATE_WINDOW {
                self.attempt_history.pop_front();
                self.attempt_history_total -= attempts;
            } else {
                break;
            }
        }
    }

    fn rolling_rate(&self) -> u64 {
        if self.attempt_history.is_empty() {
            0
        } else {
            (self.attempt_history_total as f64 / RATE_WINDOW.as_secs_f64()).round() as u64
        }
    }
}

pub fn run_manager(
    rx: Receiver<WorkerMessage>,
    start: Instant,
    pattern_set: &PatternSet,
    ntfy_topic: Option<&str>,
) -> Result<(), ManagerError> {
    let mut state = ManagerState::new();
    print_expectation_banner(expected_attempts_for_pattern_set(pattern_set));

    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(msg) => {
                let now = Instant::now();
                state.update_attempts(msg.attempts, now);
                print!("\r{}", update_progress_message(&state, pattern_set, start));
                let _ = io::stdout().flush();

                if let Some(search_hit) = msg.search_hit {
                    println!();
                    state.add_key_pair(search_hit.pattern.clone(), search_hit.key_pair.clone());
                    persist_and_report_match(
                        &search_hit.pattern,
                        &search_hit.key_pair,
                        state.total_attempts,
                        start.elapsed(),
                        ntfy_topic,
                    )?;
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                print!("\r{}", update_progress_message(&state, pattern_set, start));
                let _ = io::stdout().flush();
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(ManagerError::Runtime(
                    "Workers exited before finding a match".to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn update_progress_message(
    state: &ManagerState,
    pattern_set: &PatternSet,
    start: Instant,
) -> String {
    let elapsed_secs = start.elapsed().as_secs_f64();
    let avg_rate = if elapsed_secs > 0.0 {
        (state.total_attempts as f64 / elapsed_secs).round() as u64
    } else {
        0
    };
    let rolling = state.rolling_rate();

    let mut message = format!(
        "Attempts: {} | {} keys/sec (1s) | {} keys/sec (avg)",
        state.total_attempts.to_formatted_string(&Locale::en),
        rolling.to_formatted_string(&Locale::en),
        avg_rate.to_formatted_string(&Locale::en)
    );

    if pattern_set.patterns().len() == 1 {
        let pattern = &pattern_set.patterns()[0];
        message.push_str(" | ");
        message.push_str(&format_pattern_stats(pattern, avg_rate as f64));
        let hits = state.get_pattern_hits(pattern);
        if hits > 0 {
            message.push_str(" | ");
            message.push_str(&format_hits_message(hits));
        }
    }

    message
}

fn format_pattern_stats(pattern: &Pattern, rate: f64) -> String {
    match pattern.probability() {
        Some(prob) => {
            let expected_attempts = (1.0 / prob) as u64;
            let est_time = pattern
                .estimate_time(rate)
                .unwrap_or_else(|| "unknown".to_string());
            format!(
                "Pattern '{}': 1 in {} (est. {})",
                pattern,
                expected_attempts.to_formatted_string(&Locale::en),
                est_time
            )
        }
        None => format!("Pattern '{}': regex pattern (no estimate)", pattern),
    }
}

fn format_hits_message(n_hits: usize) -> String {
    let suffix = if n_hits == 1 { "" } else { "s" };
    format!(
        "{} key{} found",
        n_hits.to_formatted_string(&Locale::en),
        suffix
    )
}

pub fn persist_and_report_match(
    pattern: &Pattern,
    key_pair: &KeyPair,
    attempts: u64,
    elapsed: Duration,
    ntfy_topic: Option<&str>,
) -> Result<(), ManagerError> {
    let filename = pattern.to_filename();
    save_keypair_to_files(key_pair, &filename)?;

    let secs = elapsed.as_secs_f64();
    let rate = if secs > 0.0 {
        attempts as f64 / secs
    } else {
        0.0
    };

    println!(
        "Found match '{}' after {} attempts.",
        pattern,
        attempts.to_formatted_string(&Locale::en)
    );
    println!("Elapsed: {:.3}s | Rate: {:.0} keys/sec", secs, rate);
    println!("Saved to out/{} and out/{}.pub", filename, filename);

    if let Some(topic) = ntfy_topic {
        notify(
            topic,
            &format!(
                "vanity-ssh-rs found a key for pattern '{}' after {} attempts.",
                pattern,
                attempts.to_formatted_string(&Locale::en)
            ),
        )?;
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
