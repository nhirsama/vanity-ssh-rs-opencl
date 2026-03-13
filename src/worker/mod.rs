pub mod generator;
pub mod message;
pub mod thread;

pub type MatchPredicate = dyn Fn(&[u8; 32]) -> bool + Send + Sync + 'static;

pub use thread::spawn_worker_threads;
