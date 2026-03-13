use base64::{Engine as _, engine::general_purpose::STANDARD};
use humantime::format_duration;
use regex::Regex;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::keypair::KeyPair;

pub const MAX_FAST_SUFFIX_LEN: usize = 6;
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone, Debug)]
pub enum Pattern {
    Suffix(String),
    Regex(Regex),
}

impl Hash for Pattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Suffix(suffix) => suffix.hash(state),
            Self::Regex(regex) => regex.as_str().hash(state),
        }
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Suffix(lhs), Self::Suffix(rhs)) => lhs == rhs,
            (Self::Regex(lhs), Self::Regex(rhs)) => lhs.as_str() == rhs.as_str(),
            _ => false,
        }
    }
}

impl Eq for Pattern {}

impl Pattern {
    pub fn parse(input: &str) -> Result<Self, String> {
        if input.is_empty() {
            return Err("pattern must not be empty".to_string());
        }

        if input.len() >= 2 && input.starts_with('/') && input.ends_with('/') {
            let expr = &input[1..input.len() - 1];
            let regex = Regex::new(expr)
                .map_err(|err| format!("invalid regex pattern '{input}': {err}"))?;
            Ok(Self::Regex(regex))
        } else {
            Ok(Self::Suffix(input.to_string()))
        }
    }

    pub fn matches_payload(&self, payload: &str) -> bool {
        match self {
            Self::Suffix(suffix) => payload.ends_with(suffix),
            Self::Regex(regex) => regex.is_match(payload),
        }
    }

    pub fn probability(&self) -> Option<f64> {
        match self {
            Self::Suffix(suffix) => Some(1.0 / 64f64.powi(suffix.len() as i32)),
            Self::Regex(_) => None,
        }
    }

    pub fn estimate_time(&self, keys_per_second: f64) -> Option<String> {
        if keys_per_second <= 0.0 {
            return Some("unknown".to_string());
        }

        self.probability().map(|probability| {
            let expected_attempts = 1.0 / probability;
            let seconds = expected_attempts / keys_per_second;
            if !seconds.is_finite() || seconds > u64::MAX as f64 {
                return "∞".to_string();
            }
            format_duration(Duration::from_secs_f64(seconds)).to_string()
        })
    }

    pub fn to_filename(&self) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before UNIX_EPOCH")
            .as_secs();
        let label = match self {
            Self::Suffix(suffix) => suffix.clone(),
            Self::Regex(regex) => regex.as_str().to_string(),
        };
        let normalized: String = label
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .collect();
        format!("pattern_{}_{}", normalized, timestamp)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suffix(suffix) => write!(f, "{suffix}"),
            Self::Regex(regex) => write!(f, "/{}/", regex.as_str()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PatternSet {
    patterns: Vec<Pattern>,
    fast_suffixes: Vec<SuffixMatcher>,
    opencl_suffix: Option<SuffixMatcher>,
}

impl PatternSet {
    pub fn new(inputs: &[String]) -> Result<Self, String> {
        if inputs.is_empty() {
            return Err("at least one pattern is required".to_string());
        }

        let mut patterns = Vec::with_capacity(inputs.len());
        let mut fast_suffixes = Vec::new();
        for input in inputs {
            let pattern = Pattern::parse(input)?;
            if let Pattern::Suffix(suffix) = &pattern {
                if let Ok(matcher) = SuffixMatcher::new(suffix) {
                    fast_suffixes.push(matcher);
                }
            }
            patterns.push(pattern);
        }

        let opencl_suffix = if patterns.len() == 1 {
            match &patterns[0] {
                Pattern::Suffix(suffix) => SuffixMatcher::new(suffix).ok(),
                Pattern::Regex(_) => None,
            }
        } else {
            None
        };

        Ok(Self {
            patterns,
            fast_suffixes,
            opencl_suffix,
        })
    }

    pub fn patterns_display(&self) -> String {
        self.patterns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn patterns(&self) -> &[Pattern] {
        &self.patterns
    }

    pub fn matches_public_key_bytes(&self, public_key_bytes: &[u8; 32]) -> bool {
        if self
            .fast_suffixes
            .iter()
            .any(|matcher| matcher.is_match_public_key_bytes(public_key_bytes))
        {
            return true;
        }

        if self.patterns.len() == self.fast_suffixes.len() {
            return false;
        }

        let payload = encode_openssh_public_key_blob(public_key_bytes);
        self.patterns
            .iter()
            .any(|pattern| pattern.matches_payload(&payload))
    }

    pub fn first_match_label_for_public_key_bytes(
        &self,
        public_key_bytes: &[u8; 32],
    ) -> Option<String> {
        self.first_match_pattern_for_public_key_bytes(public_key_bytes)
            .map(|pattern| pattern.to_string())
    }

    pub fn first_match_pattern_for_public_key_bytes(
        &self,
        public_key_bytes: &[u8; 32],
    ) -> Option<Pattern> {
        let payload = encode_openssh_public_key_blob(public_key_bytes);
        self.patterns
            .iter()
            .find(|pattern| pattern.matches_payload(&payload))
            .cloned()
    }

    pub fn opencl_suffix_bytes(&self) -> Option<&[u8]> {
        self.opencl_suffix.as_ref().map(SuffixMatcher::suffix_bytes)
    }
}

#[derive(Clone, Debug)]
pub struct SuffixMatcher {
    suffix: Vec<u8>,
}

impl SuffixMatcher {
    pub fn new(suffix: &str) -> Result<Self, String> {
        if suffix.is_empty() || suffix.len() > MAX_FAST_SUFFIX_LEN {
            return Err(format!(
                "suffix length must be between 1 and {MAX_FAST_SUFFIX_LEN}"
            ));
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

pub fn encode_openssh_public_key_blob(public_key: &[u8; 32]) -> String {
    let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(public_key);
    STANDARD.encode(blob)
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
    use super::{
        Pattern, PatternSet, SuffixMatcher, encode_openssh_public_key_blob, target_suffix_chars,
    };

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
    fn matcher_rejects_invalid_fast_suffix() {
        assert!(SuffixMatcher::new("").is_err());
        assert!(SuffixMatcher::new("toolong").is_err());
        assert!(SuffixMatcher::new("abc=").is_err());
    }

    #[test]
    fn parses_suffix_and_regex_patterns() {
        let suffix = Pattern::parse("nhir").unwrap();
        let regex = Pattern::parse("/(?i)nhir$/").unwrap();
        assert!(matches!(suffix, Pattern::Suffix(_)));
        assert!(matches!(regex, Pattern::Regex(_)));
    }

    #[test]
    fn pattern_set_matches_long_suffix_and_regex() {
        let mut public_key = [0u8; 32];
        public_key[0] = 1;
        public_key[1] = 2;
        public_key[2] = 3;
        public_key[27] = 0x1a;
        public_key[28] = 0x2b;
        public_key[29] = 0x3c;
        public_key[30] = 0x4d;
        public_key[31] = 0x5e;

        let payload = encode_openssh_public_key_blob(&public_key);
        let long_suffix = payload[payload.len() - 8..].to_string();
        let last_three = &payload[payload.len() - 3..];
        let regex = format!("/{}$/", regex::escape(last_three));
        let inputs = vec![long_suffix, regex];
        let set = PatternSet::new(&inputs).unwrap();
        assert!(set.matches_public_key_bytes(&public_key));
    }
}
