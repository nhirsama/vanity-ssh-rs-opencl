use clap::{Parser, ValueEnum};

#[derive(Clone, Debug, ValueEnum)]
pub enum Backend {
    Cpu,
    Opencl,
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Patterns to match against the SSH public key payload.
    /// Plain text means suffix match. Use /regex/ for regex matching.
    #[arg(value_name = "PATTERN", required = true, num_args = 1..)]
    pub patterns: Vec<String>,

    /// Number of threads to use (defaults to number of physical CPU cores)
    #[arg(short, long)]
    pub threads: Option<usize>,

    /// Send notification to ntfy.sh topic when a key is found.
    #[arg(long)]
    pub ntfy: Option<String>,

    /// Compute backend. Defaults to OpenCL and falls back to CPU when needed.
    #[arg(long, value_enum, default_value_t = Backend::Opencl)]
    pub backend: Backend,
}
