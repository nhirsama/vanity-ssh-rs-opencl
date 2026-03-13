#[allow(clippy::module_inception)]
pub mod manager;
pub mod ntfy;

pub use manager::{
    ManagerError, expected_attempts_for_pattern_set, expected_attempts_from_suffix_len,
    persist_and_report_match, print_expectation_banner, print_progress_line, run_cpu_search,
};
