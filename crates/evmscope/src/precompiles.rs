//! Precompiled contracts at addresses `0x01..=0x0a`.
//!
//! evmscope implements the four that ordinary contracts use most (`ecrecover`, `sha256`,
//! `ripemd160`, `identity`). Calling one of the others (modexp, the alt_bn128 curve
//! operations, blake2f, KZG point evaluation) halts the call with
//! [`Halt::UnsupportedPrecompile`], so the gap is visible instead of silently wrong.

use crate::interpreter::Halt;
use crate::primitives::{Address, keccak256, words};

/// Highest precompile address in Cancun (`0x0a`, KZG point evaluation).
pub const LAST_PRECOMPILE: u8 = 0x0a;

/// Returns the precompile number if `address` is one of `0x01..=0x0a`.
pub fn precompile_id(address: &Address) -> Option<u8> {
    let (zeros, last) = address.0.split_at(19);
    (zeros.iter().all(|b| *b == 0) && (1..=LAST_PRECOMPILE).contains(&last[0])).then_some(last[0])
}

/// Human-readable precompile name, for traces.
pub fn name(id: u8) -> &'static str {
    match id {
        1 => "ecrecover",
        2 => "sha256",
        3 => "ripemd160",
        4 => "identity",
        5 => "modexp",
        6 => "bn254_add",
        7 => "bn254_mul",
        8 => "bn254_pairing",
        9 => "blake2f",
        10 => "point_evaluation",
        _ => "unknown",
    }
}

/// Runs precompile `id`. Returns `(gas_used, output)`.
pub fn run(id: u8, input: &[u8], gas_limit: u64) -> Result<(u64, Vec<u8>), Halt> {
    let len = input.len() as u64;
    let cost = match id {
        1 => 3_000,
        2 => 60 + 12 * words(len),
        3 => 600 + 120 * words(len),
        4 => 15 + 3 * words(len),
        _ => return Err(Halt::UnsupportedPrecompile(id)),
    };
    if cost > gas_limit {
        return Err(Halt::OutOfGas);
    }
    let output = match id {
        1 => ecrecover(input),
        2 => {
            use sha2::Digest;
            sha2::Sha256::digest(input).to_vec()
        }
        3 => {
            use ripemd::Digest;
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&ripemd::Ripemd160::digest(input));
            out
        }
        _ => input.to_vec(),
    };
    Ok((cost, output))
}

/// `ecrecover(hash, v, r, s)`: returns the signer's address left-padded to 32 bytes, or
/// empty output for an invalid signature (which still costs the full 3000 gas).
fn ecrecover(input: &[u8]) -> Vec<u8> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

    let mut buf = [0u8; 128];
    let n = input.len().min(128);
    buf[..n].copy_from_slice(&input[..n]);
    let (hash, v, sig) = (&buf[..32], &buf[32..64], &buf[64..128]);

    // v must be exactly 27 or 28, encoded as a full 32-byte word.
    if v[..31].iter().any(|b| *b != 0) || !(v[31] == 27 || v[31] == 28) {
        return Vec::new();
    }
    let Ok(mut signature) = Signature::from_slice(sig) else {
        return Vec::new();
    };
    let mut recid = v[31] - 27;
    // The precompile accepts high-s signatures; normalise and flip the parity bit instead.
    if let Some(normalized) = signature.normalize_s() {
        signature = normalized;
        recid ^= 1;
    }
    let Some(recid) = RecoveryId::from_byte(recid) else {
        return Vec::new();
    };
    match VerifyingKey::recover_from_prehash(hash, &signature, recid) {
        Ok(key) => {
            let point = key.to_encoded_point(false);
            let mut out = keccak256(&point.as_bytes()[1..]).to_vec();
            out[..12].fill(0);
            out
        }
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hex;

    #[test]
    fn recognises_precompile_addresses() {
        assert_eq!(precompile_id(&Address::from_low_u64(1)), Some(1));
        assert_eq!(precompile_id(&Address::from_low_u64(10)), Some(10));
        assert_eq!(precompile_id(&Address::from_low_u64(11)), None);
        assert_eq!(precompile_id(&Address::ZERO), None);
    }

    #[test]
    fn sha256_and_ripemd160_of_empty_input() {
        let (gas, out) = run(2, &[], 100).unwrap();
        assert_eq!(gas, 60);
        assert_eq!(hex::encode(&out), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let (_, out) = run(3, &[], 1_000).unwrap();
        assert_eq!(hex::encode(&out[12..]), "9c1185a5c5e9fc54612808977ee8f548b2258d31");
    }

    #[test]
    fn ecrecover_recovers_a_known_signer() {
        // A signature from the go-ethereum precompile test suite.
        let input = hex::decode(concat!(
            "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e",
            "000000000000000000000000000000000000000000000000000000000000001b",
            "38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e",
            "789d1dd423d25f0772d2748d60f7e4b81bb14d086eba8e8e8efb6dcff8a4ae02"
        ))
        .unwrap();
        let (gas, out) = run(1, &input, 3_000).unwrap();
        assert_eq!(gas, 3_000);
        assert_eq!(hex::encode(&out), "000000000000000000000000ceaccac640adf55b2028469bd36ba501f28b699d");
    }

    #[test]
    fn ecrecover_rejects_bad_v_and_unsupported_ids_halt() {
        let mut input = vec![0u8; 128];
        input[63] = 29;
        assert_eq!(run(1, &input, 3_000).unwrap().1, Vec::<u8>::new());
        assert_eq!(run(5, &[], 1_000_000), Err(Halt::UnsupportedPrecompile(5)));
        assert_eq!(run(4, &[1, 2, 3], 17), Err(Halt::OutOfGas));
    }
}
