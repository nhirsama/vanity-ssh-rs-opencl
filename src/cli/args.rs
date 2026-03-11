use crate::core::pattern::DEFAULT_TARGET_SUFFIX;
use clap::{Parser, ValueEnum};

#[derive(Clone, Debug, ValueEnum)]
pub enum Backend {
    Cpu,
    Opencl,
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Number of threads to use (defaults to number of physical CPU cores)
    #[arg(short, long)]
    pub threads: Option<usize>,

    /// Base64 suffix to match in the SSH public key payload (1..=6 chars).
    /// Example smoke test: "nhir" (4 chars). Full target: "/+nhir" (6 chars).
    #[arg(long, default_value = DEFAULT_TARGET_SUFFIX)]
    pub suffix: String,

    /// Compute backend. Use "opencl" to probe and run on GPU when available.
    #[arg(long, value_enum, default_value_t = Backend::Cpu)]
    pub backend: Backend,
}
