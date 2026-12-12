//! Block and transaction inputs.

use serde::{Deserialize, Serialize};

use crate::primitives::{Address, B256, U256, keccak256, words};

/// Block-level values visible to contracts (`NUMBER`, `TIMESTAMP`, `COINBASE`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockEnv {
    pub number: u64,
    pub timestamp: u64,
    pub coinbase: Address,
    pub prevrandao: U256,
    pub gas_limit: u64,
    pub basefee: U256,
    pub chain_id: u64,
    pub blob_base_fee: U256,
}

impl Default for BlockEnv {
    fn default() -> Self {
        BlockEnv {
            number: 20_000_000,
            timestamp: 1_735_689_600,
            coinbase: Address::from_low_u64(0xc014ba5e),
            prevrandao: U256::ZERO,
            gas_limit: 30_000_000,
            basefee: U256::ZERO,
            chain_id: 1,
            blob_base_fee: U256::from(1),
        }
    }
}

impl BlockEnv {
    /// Hash of an earlier block, for `BLOCKHASH`. There is no real chain behind this
    /// in-memory EVM, so hashes are derived deterministically from the block number.
    pub fn block_hash(&self, number: u64) -> B256 {
        keccak256(&number.to_be_bytes())
    }
}

/// A transaction to execute. `to: None` deploys a contract with `data` as init code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Transaction {
    pub caller: Address,
    pub to: Option<Address>,
    pub value: U256,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
    pub gas_limit: u64,
    /// The effective gas price. Must be at least the block base fee.
    pub gas_price: U256,
    /// EIP-2930 access list: addresses and storage keys to pre-warm.
    pub access_list: Vec<(Address, Vec<U256>)>,
    /// EIP-4844 blob versioned hashes, readable with `BLOBHASH`.
    pub blob_hashes: Vec<B256>,
}

impl Default for Transaction {
    fn default() -> Self {
        Transaction {
            caller: Address::from_low_u64(0xca11e5),
            to: None,
            value: U256::ZERO,
            data: Vec::new(),
            gas_limit: 1_000_000,
            gas_price: U256::ZERO,
            access_list: Vec::new(),
            blob_hashes: Vec::new(),
        }
    }
}

impl Transaction {
    /// Gas charged before any code runs: the base fee of a transaction, calldata,
    /// contract creation (EIP-2/EIP-3860) and the access list (EIP-2930).
    pub fn intrinsic_gas(&self) -> u64 {
        let zeros = self.data.iter().filter(|b| **b == 0).count() as u64;
        let non_zeros = self.data.len() as u64 - zeros;
        let mut gas = 21_000 + 4 * zeros + 16 * non_zeros;
        if self.to.is_none() {
            gas += 32_000 + 2 * words(self.data.len() as u64);
        }
        for (_, keys) in &self.access_list {
            gas += 2_400 + 1_900 * keys.len() as u64;
        }
        gas
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::primitives::hex::encode_prefixed(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        crate::primitives::hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Address of a contract deployed with `CREATE`: `keccak256(rlp([sender, nonce]))[12..]`.
pub fn create_address(sender: Address, nonce: u64) -> Address {
    let nonce_bytes = nonce.to_be_bytes();
    let trimmed = &nonce_bytes[nonce_bytes.iter().position(|b| *b != 0).unwrap_or(8)..];
    let mut payload = Vec::with_capacity(30);
    payload.push(0x80 + 20);
    payload.extend_from_slice(&sender.0);
    match trimmed {
        [] => payload.push(0x80),
        [b] if *b < 0x80 => payload.push(*b),
        bytes => {
            payload.push(0x80 + bytes.len() as u8);
            payload.extend_from_slice(bytes);
        }
    }
    let mut rlp = vec![0xc0 + payload.len() as u8];
    rlp.extend_from_slice(&payload);
    let hash = keccak256(&rlp);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    Address(out)
}

/// Address of a contract deployed with `CREATE2` (EIP-1014).
pub fn create2_address(sender: Address, salt: U256, init_code_hash: B256) -> Address {
    let mut buf = Vec::with_capacity(85);
    buf.push(0xff);
    buf.extend_from_slice(&sender.0);
    buf.extend_from_slice(&salt.to_be_bytes::<32>());
    buf.extend_from_slice(&init_code_hash);
    let hash = keccak256(&buf);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    Address(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_address_matches_known_deployments() {
        // The first two contracts deployed by 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0.
        let sender: Address = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0".parse().unwrap();
        assert_eq!(create_address(sender, 0).to_string(), "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d");
        assert_eq!(create_address(sender, 1).to_string(), "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8");
    }

    #[test]
    fn create2_matches_eip1014_example() {
        // Example 0 from EIP-1014.
        let addr = create2_address(Address::ZERO, U256::ZERO, keccak256(&[0x00]));
        assert_eq!(addr.to_string(), "0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38");
    }

    #[test]
    fn intrinsic_gas_counts_calldata_bytes() {
        let tx = Transaction { to: Some(Address::ZERO), data: vec![0, 1, 0, 2], ..Default::default() };
        assert_eq!(tx.intrinsic_gas(), 21_000 + 2 * 4 + 2 * 16);
        let create = Transaction { to: None, data: vec![1; 33], ..Default::default() };
        assert_eq!(create.intrinsic_gas(), 21_000 + 33 * 16 + 32_000 + 2 * 2);
    }
}
