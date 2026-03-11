use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use ed25519_dalek::SecretKey;
use ed25519_dalek::hazmat::ExpandedSecretKey;
use rand::RngCore;
use rand::SeedableRng;
use rand::rngs::OsRng;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;

pub const BATCH_SIZE: usize = 512;

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub secret_key: SecretKey,
    pub public_key: CompressedEdwardsY,
}

pub struct BatchSearcher {
    batch_size: usize,
    rng: ChaCha20Rng,
    secret_keys: Vec<SecretKey>,
    public_points: Vec<EdwardsPoint>,
}

impl BatchSearcher {
    pub fn new(batch_size: usize) -> Self {
        Self {
            batch_size,
            rng: fast_rng(),
            secret_keys: Vec::with_capacity(batch_size),
            public_points: Vec::with_capacity(batch_size),
        }
    }

    pub fn find_keypair_in_next_batch<P>(&mut self, predicate: P) -> Option<KeyPair>
    where
        P: Fn(&[u8; 32]) -> bool,
    {
        self.secret_keys.clear();
        self.public_points.clear();

        for _ in 0..self.batch_size {
            let mut secret_key = SecretKey::default();
            self.rng.fill_bytes(&mut secret_key);
            let expanded_secret_key = ExpandedSecretKey::from(&secret_key);
            let public_point = EdwardsPoint::mul_base(&expanded_secret_key.scalar);
            self.secret_keys.push(secret_key);
            self.public_points.push(public_point);
        }

        let compressed_points = EdwardsPoint::compress_batch(&self.public_points);

        for (idx, compressed) in compressed_points.into_iter().enumerate() {
            let bytes = compressed.to_bytes();
            if predicate(&bytes) {
                return Some(KeyPair {
                    secret_key: self.secret_keys[idx],
                    public_key: compressed,
                });
            }
        }

        None
    }
}

#[allow(dead_code)]
pub fn generate_keypair_batch(batch_size: usize) -> Vec<KeyPair> {
    let mut csprng = fast_rng();
    let mut secret_keys = Vec::with_capacity(batch_size);
    let mut public_points = Vec::with_capacity(batch_size);

    for _ in 0..batch_size {
        let mut secret_key = SecretKey::default();
        csprng.fill_bytes(&mut secret_key);
        let expanded_secret_key = ExpandedSecretKey::from(&secret_key);
        let public_point = EdwardsPoint::mul_base(&expanded_secret_key.scalar);
        secret_keys.push(secret_key);
        public_points.push(public_point);
    }

    let compressed_points = EdwardsPoint::compress_batch(&public_points);

    secret_keys
        .into_iter()
        .zip(compressed_points.into_iter())
        .map(|(secret_key, compressed)| KeyPair {
            secret_key,
            public_key: compressed,
        })
        .collect()
}

#[allow(dead_code)]
pub fn find_keypair_in_batch<P>(batch_size: usize, predicate: P) -> Option<KeyPair>
where
    P: Fn(&[u8; 32]) -> bool,
{
    let mut searcher = BatchSearcher::new(batch_size);
    searcher.find_keypair_in_next_batch(predicate)
}

#[allow(dead_code)]
pub fn find_keypair_from_secret_bytes_batch<P>(secret_bytes: &[u8], predicate: P) -> Option<KeyPair>
where
    P: Fn(&[u8; 32]) -> bool,
{
    if !secret_bytes.len().is_multiple_of(32) {
        return None;
    }

    let n_keys = secret_bytes.len() / 32;
    if n_keys == 0 {
        return None;
    }

    let mut public_points = Vec::with_capacity(n_keys);
    for chunk in secret_bytes.chunks_exact(32) {
        let mut secret_key = SecretKey::default();
        secret_key.copy_from_slice(chunk);
        let expanded_secret_key = ExpandedSecretKey::from(&secret_key);
        public_points.push(EdwardsPoint::mul_base(&expanded_secret_key.scalar));
    }

    let compressed_points = EdwardsPoint::compress_batch(&public_points);
    for (idx, compressed) in compressed_points.into_iter().enumerate() {
        let bytes = compressed.to_bytes();
        if predicate(&bytes) {
            let begin = idx * 32;
            let end = begin + 32;
            let mut secret_key = SecretKey::default();
            secret_key.copy_from_slice(&secret_bytes[begin..end]);
            return Some(KeyPair {
                secret_key,
                public_key: compressed,
            });
        }
    }

    None
}

#[allow(dead_code)]
pub fn find_keypair_from_secret_bytes_batch_parallel<P>(
    secret_bytes: &[u8],
    splits: usize,
    predicate: &P,
) -> Option<KeyPair>
where
    P: Fn(&[u8; 32]) -> bool + Sync,
{
    if !secret_bytes.len().is_multiple_of(32) || secret_bytes.is_empty() || splits == 0 {
        return None;
    }

    let n_keys = secret_bytes.len() / 32;
    let keys_per_chunk = n_keys.div_ceil(splits);

    (0..splits)
        .into_par_iter()
        .filter_map(|chunk_idx| {
            let key_start = chunk_idx * keys_per_chunk;
            if key_start >= n_keys {
                return None;
            }
            let key_end = ((chunk_idx + 1) * keys_per_chunk).min(n_keys);
            let byte_start = key_start * 32;
            let byte_end = key_end * 32;
            find_keypair_from_secret_bytes_batch(&secret_bytes[byte_start..byte_end], |bytes| {
                predicate(bytes)
            })
        })
        .find_any(|_| true)
}

fn fast_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    ChaCha20Rng::from_seed(seed)
}

pub mod bench_helpers {
    use super::*;

    #[allow(dead_code)]
    pub fn generate_secret_key() -> SecretKey {
        let mut csprng = OsRng;
        let mut secret_key = SecretKey::default();
        csprng.fill_bytes(&mut secret_key);
        secret_key
    }

    #[allow(dead_code)]
    pub fn expand_secret_key(secret_key: &SecretKey) -> ExpandedSecretKey {
        ExpandedSecretKey::from(secret_key)
    }

    #[allow(dead_code)]
    pub fn compute_mul_base(expanded: &ExpandedSecretKey) -> EdwardsPoint {
        EdwardsPoint::mul_base(&expanded.scalar)
    }

    #[allow(dead_code)]
    pub fn compress_point(point: &EdwardsPoint) -> CompressedEdwardsY {
        point.compress()
    }
}
