//! Library API for vanity SSH key generation.

pub mod app;
pub mod cli;
pub mod core;
pub mod gpu;
mod notify;
pub mod worker;

pub use app::{AppError, run};
