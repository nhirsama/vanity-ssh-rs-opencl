use crate::core::keypair::{BatchSearcher, KeyPair};

pub fn generate_and_check_batch<P>(searcher: &mut BatchSearcher, predicate: P) -> Option<KeyPair>
where
    P: Fn(&[u8; 32]) -> bool,
{
    searcher.find_keypair_in_next_batch(predicate)
}
