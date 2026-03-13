//! Library API for vanity SSH key generation.

pub mod app;
pub mod cli;
pub mod core;
pub mod gpu;
pub mod manager;
pub mod worker;

pub use app::{AppError, run};
