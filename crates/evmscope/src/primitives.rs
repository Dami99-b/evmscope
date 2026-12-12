//! Core value types: 256-bit words, 20-byte addresses, hashing and hex helpers.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A 256-bit EVM word. The arithmetic itself comes from `ruint`, the same
/// integer library used by production Rust clients.
pub type U256 = ruint::aliases::U256;

/// A 32-byte hash.
pub type B256 = [u8; 32];

/// `keccak256("")`: the code hash of every account without code.
pub const KECCAK_EMPTY: B256 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Keccak-256 as used by Ethereum (the original Keccak padding, not NIST SHA3).
pub fn keccak256(data: &[u8]) -> B256 {
    use tiny_keccak::{Hasher, Keccak};
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

/// A 20-byte account address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub const ZERO: Address = Address([0; 20]);

    /// The low 20 bytes of a word, which is how the EVM turns stack values into addresses.
    pub fn from_word(word: U256) -> Self {
        let bytes = word.to_be_bytes::<32>();
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[12..]);
        Address(out)
    }

    /// The address left-padded to a 32-byte word.
    pub fn to_word(self) -> U256 {
        let mut bytes = [0u8; 32];
        bytes[12..].copy_from_slice(&self.0);
        U256::from_be_bytes(bytes)
    }

    /// A short address such as `0x...0001`, handy for tests and precompiles.
    pub fn from_low_u64(n: u64) -> Self {
        let mut out = [0u8; 20];
        out[12..].copy_from_slice(&n.to_be_bytes());
        Address(out)
    }

    /// Mixed-case checksum encoding from EIP-55.
    pub fn to_checksum(&self) -> String {
        let lower = hex::encode(&self.0);
        let hash = keccak256(lower.as_bytes());
        let mut out = String::with_capacity(42);
        out.push_str("0x");
        for (i, c) in lower.chars().enumerate() {
            let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
            if c.is_ascii_alphabetic() && nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        }
        out
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(&self.0))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Address {
    type Err = hex::HexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s)?;
        let arr: [u8; 20] = bytes.try_into().map_err(|b: Vec<u8>| hex::HexError::Length(b.len()))?;
        Ok(Address(arr))
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Number of 32-byte words needed to hold `len` bytes.
pub fn words(len: u64) -> u64 {
    len.div_ceil(32)
}

/// Minimal hex encoding and decoding, so the core crate stays dependency-light.
pub mod hex {
    use std::fmt::Write;

    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum HexError {
        #[error("hex string has an odd number of digits")]
        OddLength,
        #[error("invalid hex character {0:?}")]
        InvalidChar(char),
        #[error("expected 20 bytes, got {0}")]
        Length(usize),
    }

    pub fn encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn encode_prefixed(bytes: &[u8]) -> String {
        format!("0x{}", encode(bytes))
    }

    /// Decodes hex with an optional `0x` prefix. Whitespace and `_` separators are ignored.
    pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
        let s = s.trim();
        let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
        let digits: Vec<u8> = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '_')
            .map(|c| c.to_digit(16).map(|d| d as u8).ok_or(HexError::InvalidChar(c)))
            .collect::<Result<_, _>>()?;
        if !digits.len().is_multiple_of(2) {
            return Err(HexError::OddLength);
        }
        Ok(digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
    }
}

/// Helpers for reading a word as a signed (two's complement) integer.
pub mod i256 {
    use super::U256;

    pub const MIN: U256 = U256::from_limbs([0, 0, 0, 0x8000_0000_0000_0000]);

    pub fn is_negative(x: U256) -> bool {
        x.bit(255)
    }

    pub fn negate(x: U256) -> U256 {
        x.wrapping_neg()
    }

    fn abs(x: U256) -> U256 {
        if is_negative(x) { negate(x) } else { x }
    }

    /// `SDIV`: truncates toward zero; `MIN / -1` overflows back to `MIN`; division by zero is zero.
    pub fn div(a: U256, b: U256) -> U256 {
        if b.is_zero() {
            return U256::ZERO;
        }
        if a == MIN && b == U256::MAX {
            return MIN;
        }
        let q = abs(a) / abs(b);
        if is_negative(a) ^ is_negative(b) { negate(q) } else { q }
    }

    /// `SMOD`: the result takes the sign of the dividend; modulo by zero is zero.
    pub fn rem(a: U256, b: U256) -> U256 {
        if b.is_zero() {
            return U256::ZERO;
        }
        let r = abs(a) % abs(b);
        if is_negative(a) { negate(r) } else { r }
    }

    /// Signed less-than, by flipping the sign bit and comparing unsigned.
    pub fn lt(a: U256, b: U256) -> bool {
        (a ^ MIN) < (b ^ MIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_of_empty_matches_constant() {
        assert_eq!(keccak256(&[]), KECCAK_EMPTY);
    }

    #[test]
    fn checksum_matches_eip55_vectors() {
        for s in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            let addr: Address = s.parse().unwrap();
            assert_eq!(addr.to_checksum(), s);
        }
    }

    #[test]
    fn hex_round_trip_and_errors() {
        assert_eq!(hex::decode("0xdead_beef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(hex::decode("abc"), Err(hex::HexError::OddLength));
        assert_eq!(hex::decode("zz"), Err(hex::HexError::InvalidChar('z')));
        assert_eq!(hex::encode_prefixed(&[1, 2]), "0x0102");
    }

    #[test]
    fn signed_division_edge_cases() {
        let neg = |n: u64| U256::from(n).wrapping_neg();
        assert_eq!(i256::div(neg(7), U256::from(2)), neg(3));
        assert_eq!(i256::div(i256::MIN, U256::MAX), i256::MIN);
        assert_eq!(i256::rem(neg(7), U256::from(2)), neg(1));
        assert_eq!(i256::rem(U256::from(7), neg(2)), U256::from(1));
        assert!(i256::lt(neg(1), U256::ZERO));
    }
}
