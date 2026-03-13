use crate::core::keypair::KeyPair;
use crate::core::pattern::Pattern;

pub struct SearchHit {
    pub key_pair: KeyPair,
    pub pattern: Pattern,
}

pub struct WorkerMessage {
    pub attempts: u64,
    pub search_hit: Option<SearchHit>,
}
