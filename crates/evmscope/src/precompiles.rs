//! Precompiled contracts at addresses `0x01..=0x0a`.
//!
//! | Address | Name | Implementation |
//! |---|---|---|
//! | `0x01` | `ecrecover` | k256 |
//! | `0x02` | `sha256` | sha2 |
//! | `0x03` | `ripemd160` | ripemd |
//! | `0x04` | `identity` | here |
//! | `0x05` | `modexp` (EIP-198, EIP-2565 pricing) | pricing here, arithmetic with num-bigint |
//! | `0x06`–`0x08` | alt_bn128 add, mul, pairing (EIP-196, EIP-197, EIP-1108) | arkworks, the curve library revm uses |
//! | `0x09` | `blake2f` (EIP-152) | written from scratch here |
//! | `0x0a` | KZG point evaluation (EIP-4844) | not implemented: halts with [`Halt::UnsupportedPrecompile`] |
//!
//! A precompile that fails (bad input, out of gas) halts the call and consumes all the gas
//! it was given, exactly like an exceptional halt in ordinary code.

use crate::interpreter::Halt;
use crate::primitives::{Address, U256, keccak256, words};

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

type Output = Result<(u64, Vec<u8>), Halt>;

fn charge(cost: u64, gas_limit: u64) -> Result<(), Halt> {
    if cost > gas_limit { Err(Halt::OutOfGas) } else { Ok(()) }
}

/// Runs precompile `id`. Returns `(gas_used, output)`.
pub fn run(id: u8, input: &[u8], gas_limit: u64) -> Output {
    let len = input.len() as u64;
    match id {
        1 => {
            charge(3_000, gas_limit)?;
            Ok((3_000, ecrecover(input)))
        }
        2 => {
            use sha2::Digest;
            let cost = 60 + 12 * words(len);
            charge(cost, gas_limit)?;
            Ok((cost, sha2::Sha256::digest(input).to_vec()))
        }
        3 => {
            use ripemd::Digest;
            let cost = 600 + 120 * words(len);
            charge(cost, gas_limit)?;
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&ripemd::Ripemd160::digest(input));
            Ok((cost, out))
        }
        4 => {
            let cost = 15 + 3 * words(len);
            charge(cost, gas_limit)?;
            Ok((cost, input.to_vec()))
        }
        5 => modexp(input, gas_limit),
        6 => bn254::add(input, gas_limit),
        7 => bn254::mul(input, gas_limit),
        8 => bn254::pairing(input, gas_limit),
        9 => blake2f(input, gas_limit),
        _ => Err(Halt::UnsupportedPrecompile(id)),
    }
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

/// Reads `N` bytes at `offset`, padding with zeros past the end of `input`.
fn padded<const N: usize>(input: &[u8], offset: u64) -> [u8; N] {
    let mut out = [0u8; N];
    if let Ok(start) = usize::try_from(offset)
        && start < input.len()
    {
        let n = (input.len() - start).min(N);
        out[..n].copy_from_slice(&input[start..start + n]);
    }
    out
}

// ---------------------------------------------------------------------------------------
// 0x05 modexp
// ---------------------------------------------------------------------------------------

/// EIP-2565 pricing: `max(200, words(max(base_len, mod_len))² × iterations / 3)`, where
/// `iterations` is roughly the bit length of the exponent.
pub fn modexp_gas(base_len: u64, exp_len: u64, mod_len: u64, exp_head: U256) -> u64 {
    let words = U256::from(base_len.max(mod_len).div_ceil(8));
    let complexity = words * words;
    let iterations = if exp_len <= 32 && exp_head.is_zero() {
        0
    } else if exp_len <= 32 {
        exp_head.bit_len() as u64 - 1
    } else {
        8u64.saturating_mul(exp_len - 32).saturating_add(exp_head.bit_len().max(1) as u64 - 1)
    }
    .max(1);
    let gas = complexity * U256::from(iterations) / U256::from(3);
    gas.saturating_to::<u64>().max(200)
}

/// `base^exp mod modulus` for arbitrary-length big-endian numbers.
fn modexp(input: &[u8], gas_limit: u64) -> Output {
    charge(200, gas_limit)?;
    let header = |i: u64| U256::from_be_bytes(padded::<32>(input, i * 32));
    // Lengths beyond 64 bits could never be paid for.
    let base_len = u64::try_from(header(0)).map_err(|_| Halt::PrecompileFailed)?;
    let mod_len = u64::try_from(header(2)).map_err(|_| Halt::PrecompileFailed)?;
    let exp_len = u64::try_from(header(1)).unwrap_or(u64::MAX);
    let body = input.get(96..).unwrap_or_default();

    // The first (up to) 32 bytes of the exponent decide the price.
    let head_len = exp_len.min(32) as usize;
    let head_bytes = padded::<32>(body, base_len);
    let mut head = [0u8; 32];
    head[32 - head_len..].copy_from_slice(&head_bytes[..head_len]);
    let gas = modexp_gas(base_len, exp_len, mod_len, U256::from_be_bytes(head));
    charge(gas, gas_limit)?;
    if base_len == 0 && mod_len == 0 {
        return Ok((gas, Vec::new()));
    }

    // Having paid, every length is small enough to allocate.
    let read = |offset: u64, len: u64| -> Vec<u8> {
        let len = len as usize;
        let mut out = vec![0u8; len];
        if let Ok(start) = usize::try_from(offset)
            && start < body.len()
        {
            let n = (body.len() - start).min(len);
            out[..n].copy_from_slice(&body[start..start + n]);
        }
        out
    };
    let base = num_bigint::BigUint::from_bytes_be(&read(0, base_len));
    let exp = num_bigint::BigUint::from_bytes_be(&read(base_len, exp_len));
    let modulus = num_bigint::BigUint::from_bytes_be(&read(base_len.saturating_add(exp_len), mod_len));

    let mod_len = mod_len as usize;
    let mut out = vec![0u8; mod_len];
    if modulus.bits() > 0 {
        let result = base.modpow(&exp, &modulus).to_bytes_be();
        let n = result.len().min(mod_len);
        out[mod_len - n..].copy_from_slice(&result[result.len() - n..]);
    }
    Ok((gas, out))
}

// ---------------------------------------------------------------------------------------
// 0x06..=0x08 alt_bn128
// ---------------------------------------------------------------------------------------

mod bn254 {
    use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
    use ark_ff::{One, PrimeField, Zero};
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

    use super::{Output, charge, padded};
    use crate::interpreter::Halt;

    /// A field element, big-endian. Values at or above the field modulus are rejected.
    fn fq(bytes: &[u8]) -> Result<Fq, Halt> {
        let mut le = [0u8; 32];
        le.copy_from_slice(&bytes[..32]);
        le.reverse();
        Fq::deserialize_uncompressed(&le[..]).map_err(|_| Halt::PrecompileFailed)
    }

    /// A G1 point `(x, y)`; `(0, 0)` is the point at infinity.
    fn g1(bytes: &[u8]) -> Result<G1Affine, Halt> {
        let (x, y) = (fq(&bytes[0..32])?, fq(&bytes[32..64])?);
        if x.is_zero() && y.is_zero() {
            return Ok(G1Affine::zero());
        }
        let p = G1Affine::new_unchecked(x, y);
        if p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() {
            Ok(p)
        } else {
            Err(Halt::PrecompileFailed)
        }
    }

    /// A G2 point. Each coordinate is an Fq2 element encoded imaginary part first (EIP-197).
    fn g2(bytes: &[u8]) -> Result<G2Affine, Halt> {
        let x = Fq2::new(fq(&bytes[32..64])?, fq(&bytes[0..32])?);
        let y = Fq2::new(fq(&bytes[96..128])?, fq(&bytes[64..96])?);
        if x.is_zero() && y.is_zero() {
            return Ok(G2Affine::zero());
        }
        let p = G2Affine::new_unchecked(x, y);
        if p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() {
            Ok(p)
        } else {
            Err(Halt::PrecompileFailed)
        }
    }

    fn encode(p: G1Affine) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        if let Some((x, y)) = p.xy() {
            for (coord, dst) in [(x, 0), (y, 32)] {
                let mut le = [0u8; 32];
                coord.serialize_uncompressed(&mut le[..]).expect("32-byte field element");
                le.reverse();
                out[dst..dst + 32].copy_from_slice(&le);
            }
        }
        out
    }

    pub fn add(input: &[u8], gas_limit: u64) -> Output {
        charge(150, gas_limit)?;
        let input = padded::<128>(input, 0);
        let sum = G1Projective::from(g1(&input[..64])?) + g1(&input[64..])?;
        Ok((150, encode(sum.into_affine())))
    }

    pub fn mul(input: &[u8], gas_limit: u64) -> Output {
        charge(6_000, gas_limit)?;
        let input = padded::<96>(input, 0);
        let p = g1(&input[..64])?;
        let scalar = Fr::from_be_bytes_mod_order(&input[64..96]);
        Ok((6_000, encode(p.mul_bigint(scalar.into_bigint()).into_affine())))
    }

    /// Checks `e(a1, b1) · e(a2, b2) · … = 1`. Returns 1 or 0 as a 32-byte word.
    pub fn pairing(input: &[u8], gas_limit: u64) -> Output {
        let gas = 45_000 + 34_000 * (input.len() / 192) as u64;
        charge(gas, gas_limit)?;
        if !input.len().is_multiple_of(192) {
            return Err(Halt::PrecompileFailed);
        }
        let mut a = Vec::new();
        let mut b = Vec::new();
        for pair in input.chunks(192) {
            let (p, q) = (g1(&pair[..64])?, g2(&pair[64..])?);
            if !p.is_zero() && !q.is_zero() {
                a.push(p);
                b.push(q);
            }
        }
        let ok = a.is_empty() || Bn254::multi_pairing(&a, &b).0.is_one();
        let mut out = vec![0u8; 32];
        out[31] = ok as u8;
        Ok((gas, out))
    }
}

// ---------------------------------------------------------------------------------------
// 0x09 blake2f
// ---------------------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The BLAKE2b mixing function G.
#[inline(always)]
fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The BLAKE2b compression function F (RFC 7693 §3.2) with a caller-chosen round count.
pub fn blake2b_compress(rounds: u32, h: &mut [u64; 8], m: &[u64; 16], t: [u64; 2], last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t[0];
    v[13] ^= t[1];
    if last {
        v[14] = !v[14];
    }
    for round in 0..rounds as usize {
        let s = &SIGMA[round % 10];
        mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// EIP-152: input is `rounds (4, BE) ‖ h (64) ‖ m (128) ‖ t (16) ‖ f (1)`, words little-endian.
/// Costs one gas per round.
fn blake2f(input: &[u8], gas_limit: u64) -> Output {
    if input.len() != 213 {
        return Err(Halt::PrecompileFailed);
    }
    let rounds = u32::from_be_bytes(input[..4].try_into().expect("4 bytes"));
    charge(rounds as u64, gas_limit)?;
    let last = match input[212] {
        0 => false,
        1 => true,
        _ => return Err(Halt::PrecompileFailed),
    };
    let word = |at: usize| u64::from_le_bytes(input[at..at + 8].try_into().expect("8 bytes"));
    let mut h: [u64; 8] = std::array::from_fn(|i| word(4 + i * 8));
    let m: [u64; 16] = std::array::from_fn(|i| word(68 + i * 8));
    let t = [word(196), word(204)];
    blake2b_compress(rounds, &mut h, &m, t, last);
    Ok((rounds as u64, h.iter().flat_map(|w| w.to_le_bytes()).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hex;

    fn word(dec: &str) -> [u8; 32] {
        U256::from_str_radix(dec, 10).unwrap().to_be_bytes::<32>()
    }

    /// Generators of G1 and G2, encoded as the precompiles expect.
    fn g1_gen() -> Vec<u8> {
        [word("1"), word("2")].concat()
    }

    fn g2_gen() -> Vec<u8> {
        [
            word("11559732032986387107991004021392285783925812861821192530917403151452391805634"),
            word("10857046999023057135944570762232829481370756359578518086990519993285655852781"),
            word("4082367875863433681332203403145435568316851327593401208105741076214120093531"),
            word("8495653923123431417604973247489272438418190587263600148770280649306958101930"),
        ]
        .concat()
    }

    const FIELD_MODULUS: &str = "21888242871839275222246405745257275088696311157297823662689037894645226208583";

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
    fn bad_inputs_and_unsupported_ids_halt() {
        let mut input = vec![0u8; 128];
        input[63] = 29;
        assert_eq!(run(1, &input, 3_000).unwrap().1, Vec::<u8>::new());
        assert_eq!(run(10, &[], 1_000_000), Err(Halt::UnsupportedPrecompile(10)));
        assert_eq!(run(4, &[1, 2, 3], 17), Err(Halt::OutOfGas));
    }

    #[test]
    fn modexp_matches_the_eip198_example() {
        // 3^(p-1) mod p = 1 for the secp256k1 field prime p (Fermat's little theorem).
        let input = hex::decode(concat!(
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000020",
            "0000000000000000000000000000000000000000000000000000000000000020",
            "03",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
        ))
        .unwrap();
        let (gas, out) = run(5, &input, 100_000).unwrap();
        assert_eq!(gas, 1_360, "words(32)² = 16, 255 iterations, / 3");
        assert_eq!(U256::from_be_slice(&out), U256::from(1));
        assert_eq!(out.len(), 32);
    }

    #[test]
    fn modexp_edge_cases() {
        // Zero modulus gives zeros of the modulus length; empty base and modulus give nothing.
        let mut input = [U256::from(1), U256::from(1), U256::from(2)].map(|v| v.to_be_bytes::<32>()).concat();
        input.extend([7, 3, 0, 0]);
        assert_eq!(run(5, &input, 1_000).unwrap(), (200, vec![0, 0]));
        let empty = [U256::ZERO, U256::from(64), U256::ZERO].map(|v| v.to_be_bytes::<32>()).concat();
        assert_eq!(run(5, &empty, 1_000).unwrap().1, Vec::<u8>::new());
        // A length that could never be paid for fails instead of allocating.
        let huge = [U256::MAX, U256::ZERO, U256::from(1)].map(|v| v.to_be_bytes::<32>()).concat();
        assert_eq!(run(5, &huge, 1_000_000), Err(Halt::PrecompileFailed));
        assert_eq!(modexp_gas(0, 1_000, 32, U256::from(1)), 16 * 8 * 968 / 3);
    }

    #[test]
    fn bn254_add_and_mul_agree_and_pairing_checks_out() {
        let (gas, doubled) = run(6, &[g1_gen(), g1_gen()].concat(), 150).unwrap();
        assert_eq!(gas, 150);
        let (gas, times_two) = run(7, &[g1_gen(), word("2").to_vec()].concat(), 6_000).unwrap();
        assert_eq!(gas, 6_000);
        assert_eq!(doubled, times_two);
        assert_eq!(
            hex::encode(&doubled),
            "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd315ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4"
        );

        // e(G1, G2) · e(−G1, G2) = 1, while e(G1, G2) alone is not.
        let p = U256::from_str_radix(FIELD_MODULUS, 10).unwrap();
        let neg_g1 = [word("1"), (p - U256::from(2)).to_be_bytes::<32>()].concat();
        let input = [g1_gen(), g2_gen(), neg_g1, g2_gen()].concat();
        let (gas, out) = run(8, &input, 200_000).unwrap();
        assert_eq!(gas, 45_000 + 2 * 34_000);
        assert_eq!(out[31], 1);
        assert_eq!(run(8, &[g1_gen(), g2_gen()].concat(), 200_000).unwrap().1[31], 0);
        assert_eq!(run(8, &[], 45_000).unwrap().1[31], 1, "an empty product is 1");

        // Off-curve points and bad lengths fail.
        assert_eq!(run(6, &[word("1"), word("3")].concat(), 150), Err(Halt::PrecompileFailed));
        assert_eq!(run(8, &[0u8; 191], 1_000_000), Err(Halt::PrecompileFailed));
        assert_eq!(run(7, &[], 5_999), Err(Halt::OutOfGas));
    }

    /// Builds the blake2f input that hashes "abc" with BLAKE2b-512 in one block.
    fn blake2_abc(rounds: u32, flag: u8) -> Vec<u8> {
        let mut h = BLAKE2B_IV;
        h[0] ^= 0x0101_0040; // parameter block: digest length 64, fanout 1, depth 1
        let mut input = rounds.to_be_bytes().to_vec();
        input.extend(h.iter().flat_map(|w| w.to_le_bytes()));
        let mut block = [0u8; 128];
        block[..3].copy_from_slice(b"abc");
        input.extend(block);
        input.extend(3u64.to_le_bytes());
        input.extend(0u64.to_le_bytes());
        input.push(flag);
        input
    }

    #[test]
    fn blake2f_computes_blake2b_of_abc() {
        let (gas, out) = run(9, &blake2_abc(12, 1), 12).unwrap();
        assert_eq!(gas, 12);
        assert_eq!(
            hex::encode(&out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(run(9, &blake2_abc(12, 1), 11), Err(Halt::OutOfGas));
        assert_eq!(run(9, &blake2_abc(12, 2), 100), Err(Halt::PrecompileFailed), "final flag must be 0 or 1");
        assert_eq!(run(9, &blake2_abc(12, 1)[1..], 100), Err(Halt::PrecompileFailed), "input must be 213 bytes");
        assert_eq!(run(9, &blake2_abc(0, 0), 0).unwrap().0, 0);
    }
}
