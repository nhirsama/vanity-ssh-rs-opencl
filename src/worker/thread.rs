use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

use crate::core::keypair::{BATCH_SIZE, BatchSearcher};
use crate::worker::MatchPredicate;
use crate::worker::generator::generate_and_check_batch;
use crate::worker::message::SearchHit;

pub fn spawn_worker_threads(
    n_threads: usize,
    tx: Sender<SearchHit>,
    stop_flag: Arc<AtomicBool>,
    total_attempts: Arc<AtomicU64>,
    predicate: Arc<MatchPredicate>,
) -> Vec<thread::JoinHandle<()>> {
    (0..n_threads)
        .map(|_| {
            let tx = tx.clone();
            let stop_flag = Arc::clone(&stop_flag);
            let total_attempts = Arc::clone(&total_attempts);
            let predicate = Arc::clone(&predicate);
            thread::spawn(move || run_worker_loop(tx, stop_flag, total_attempts, predicate))
        })
        .collect()
}

pub fn run_worker_loop(
    tx: Sender<SearchHit>,
    stop_flag: Arc<AtomicBool>,
    total_attempts: Arc<AtomicU64>,
    predicate: Arc<MatchPredicate>,
) {
    let mut searcher = BatchSearcher::new(BATCH_SIZE);

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        let result = generate_and_check_batch(&mut searcher, |bytes| predicate(bytes));
        let attempts =
            total_attempts.fetch_add(BATCH_SIZE as u64, Ordering::Relaxed) + BATCH_SIZE as u64;

        if let Some(key_pair) = result {
            send_success(&tx, key_pair, attempts, &stop_flag);
            break;
        }
    }
}

pub fn send_success(
    tx: &Sender<SearchHit>,
    key_pair: crate::core::keypair::KeyPair,
    attempts: u64,
    stop_flag: &AtomicBool,
) {
    if !stop_flag.swap(true, Ordering::Relaxed) {
        tx.send(SearchHit { key_pair, attempts }).unwrap();
    }
}
