use crate::core::keypair::KeyPair;

pub const DEFAULT_TARGET_SUFFIX: &str = "/+nhir";
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone, Debug)]
pub struct SuffixMatcher {
    suffix: Vec<u8>,
}

impl SuffixMatcher {
    pub fn new(suffix: &str) -> Result<Self, String> {
        if suffix.is_empty() || suffix.len() > 6 {
            return Err("suffix length must be between 1 and 6".to_string());
        }
        if !suffix.bytes().all(is_base64_char) {
            return Err("suffix contains non-base64 characters".to_string());
        }
        Ok(Self {
            suffix: suffix.as_bytes().to_vec(),
        })
    }

    #[allow(dead_code)]
    pub fn is_match_keypair(&self, keypair: &KeyPair) -> bool {
        self.is_match_public_key_bytes(&keypair.public_key.to_bytes())
    }

    pub fn is_match_public_key_bytes(&self, public_key_bytes: &[u8; 32]) -> bool {
        let tail = target_suffix_chars(public_key_bytes);
        let offset = tail.len() - self.suffix.len();
        tail[offset..] == self.suffix[..]
    }

    pub fn suffix_bytes(&self) -> &[u8] {
        &self.suffix
    }
}

fn is_base64_char(ch: u8) -> bool {
    ch.is_ascii_alphanumeric() || ch == b'+' || ch == b'/'
}

fn target_suffix_chars(public_key_bytes: &[u8; 32]) -> [u8; 6] {
    let c63 =
        BASE64_TABLE[(((public_key_bytes[27] & 0x0f) << 2) | (public_key_bytes[28] >> 6)) as usize];
    let c64 = BASE64_TABLE[(public_key_bytes[28] & 0x3f) as usize];
    let c65 = BASE64_TABLE[(public_key_bytes[29] >> 2) as usize];
    let c66 =
        BASE64_TABLE[(((public_key_bytes[29] & 0x03) << 4) | (public_key_bytes[30] >> 4)) as usize];
    let c67 =
        BASE64_TABLE[(((public_key_bytes[30] & 0x0f) << 2) | (public_key_bytes[31] >> 6)) as usize];
    let c68 = BASE64_TABLE[(public_key_bytes[31] & 0x3f) as usize];
    [c63, c64, c65, c66, c67, c68]
}

#[cfg(test)]
mod tests {
    use super::{SuffixMatcher, target_suffix_chars};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn encode_openssh_public_key_blob(public_key: &[u8; 32]) -> String {
        let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(public_key);
        STANDARD.encode(blob)
    }

    #[test]
    fn fast_path_suffix_matches_full_base64_encoding() {
        for x in 0u8..=255 {
            let mut public_key = [0u8; 32];
            public_key[27] = x ^ 0x1f;
            public_key[28] = x.wrapping_mul(3);
            public_key[29] = x.wrapping_mul(5);
            public_key[30] = x.wrapping_mul(7);
            public_key[31] = x.wrapping_mul(11);

            let full = encode_openssh_public_key_blob(&public_key);
            let expected = &full.as_bytes()[full.len() - 6..];
            assert_eq!(target_suffix_chars(&public_key), expected);
        }
    }

    #[test]
    fn matcher_supports_suffix_length_1_to_6() {
        let mut public_key = [0u8; 32];
        public_key[27] = 0x1a;
        public_key[28] = 0x2b;
        public_key[29] = 0x3c;
        public_key[30] = 0x4d;
        public_key[31] = 0x5e;

        let full = encode_openssh_public_key_blob(&public_key);
        for n in 1..=6 {
            let suffix = &full[full.len() - n..];
            let matcher = SuffixMatcher::new(suffix).unwrap();
            assert!(matcher.is_match_public_key_bytes(&public_key));
        }
    }

    #[test]
    fn matcher_rejects_invalid_suffix() {
        assert!(SuffixMatcher::new("").is_err());
        assert!(SuffixMatcher::new("toolong").is_err());
        assert!(SuffixMatcher::new("abc=").is_err());
    }
}
