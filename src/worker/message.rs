use crate::core::keypair::KeyPair;

pub struct SearchHit {
    pub key_pair: KeyPair,
    pub attempts: u64,
}
