use crate::core::keypair::{BatchSearcher, KeyPair};
use crate::core::pattern::SuffixMatcher;

pub fn generate_and_check_batch(
    searcher: &mut BatchSearcher,
    matcher: &SuffixMatcher,
) -> Option<KeyPair> {
    searcher.find_keypair_in_next_batch(|bytes| matcher.is_match_public_key_bytes(bytes))
}
