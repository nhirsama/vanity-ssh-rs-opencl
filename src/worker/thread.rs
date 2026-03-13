use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

use crate::core::keypair::{BATCH_SIZE, BatchSearcher};
use crate::core::pattern::{Pattern, PatternSet};
use crate::worker::generator::generate_and_check_batch;
use crate::worker::message::{SearchHit, WorkerMessage};

pub fn spawn_worker_threads(
    n_threads: usize,
    pattern_set: Arc<PatternSet>,
    tx: Sender<WorkerMessage>,
    stop_flag: Arc<AtomicBool>,
) -> Vec<thread::JoinHandle<()>> {
    (0..n_threads)
        .map(|_| {
            let tx = tx.clone();
            let pattern_set = Arc::clone(&pattern_set);
            let stop_flag = Arc::clone(&stop_flag);
            thread::spawn(move || run_worker_loop(pattern_set, tx, stop_flag))
        })
        .collect()
}

pub fn run_worker_loop(
    pattern_set: Arc<PatternSet>,
    tx: Sender<WorkerMessage>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut local_attempts = 0u64;
    let mut searcher = BatchSearcher::new(BATCH_SIZE);

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        let result = generate_and_check_batch(&mut searcher, |bytes| {
            pattern_set.matches_public_key_bytes(bytes)
        });
        local_attempts += BATCH_SIZE as u64;

        if let Some(key_pair) = result {
            let pattern = pattern_set
                .first_match_pattern_for_public_key_bytes(&key_pair.public_key.to_bytes())
                .unwrap_or_else(|| Pattern::Suffix("match".to_string()));
            send_success(&tx, key_pair, local_attempts, pattern, &stop_flag);
            break;
        }

        if local_attempts >= 1000 {
            send_progress_update(&tx, local_attempts);
            local_attempts = 0;
        }
    }
}

pub fn send_success(
    tx: &Sender<WorkerMessage>,
    key_pair: crate::core::keypair::KeyPair,
    attempts: u64,
    pattern: Pattern,
    stop_flag: &AtomicBool,
) {
    if !stop_flag.swap(true, Ordering::Relaxed) {
        tx.send(WorkerMessage {
            attempts,
            search_hit: Some(SearchHit { key_pair, pattern }),
        })
        .unwrap();
    }
}

pub fn send_progress_update(tx: &Sender<WorkerMessage>, attempts: u64) {
    tx.send(WorkerMessage {
        attempts,
        search_hit: None,
    })
    .unwrap();
}
