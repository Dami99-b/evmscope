//! Contract code plus its jump-destination analysis.

use crate::opcode::{JUMPDEST, PUSH1, PUSH32};
use crate::primitives::{B256, KECCAK_EMPTY, keccak256};

/// Immutable contract code. Valid `JUMPDEST` positions are found once, up front, by
/// walking the code and skipping `PUSH` immediates, so a `0x5b` byte inside push data
/// is never a valid jump target.
#[derive(Clone, PartialEq, Eq)]
pub struct Bytecode {
    bytes: Vec<u8>,
    jumpdests: Vec<u64>,
    hash: B256,
}

impl Bytecode {
    pub fn new(bytes: Vec<u8>) -> Self {
        let mut jumpdests = vec![0u64; bytes.len().div_ceil(64)];
        let mut pc = 0;
        while pc < bytes.len() {
            let op = bytes[pc];
            if op == JUMPDEST {
                jumpdests[pc / 64] |= 1 << (pc % 64);
            } else if (PUSH1..=PUSH32).contains(&op) {
                pc += (op - PUSH1 + 1) as usize;
            }
            pc += 1;
        }
        let hash = if bytes.is_empty() { KECCAK_EMPTY } else { keccak256(&bytes) };
        Bytecode { bytes, jumpdests, hash }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn hash(&self) -> B256 {
        self.hash
    }

    pub fn is_jumpdest(&self, pc: usize) -> bool {
        pc < self.bytes.len() && self.jumpdests[pc / 64] & (1 << (pc % 64)) != 0
    }

    /// The opcode at `pc`. Running off the end of the code behaves like `STOP`.
    pub fn op_at(&self, pc: usize) -> u8 {
        self.bytes.get(pc).copied().unwrap_or(0)
    }
}

impl Default for Bytecode {
    fn default() -> Self {
        Bytecode::new(Vec::new())
    }
}

impl std::fmt::Debug for Bytecode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytecode(0x{})", crate::primitives::hex::encode(&self.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumpdest_inside_push_data_is_not_valid() {
        // PUSH2 0x5b5b, JUMPDEST
        let code = Bytecode::new(vec![0x61, 0x5b, 0x5b, 0x5b]);
        assert!(!code.is_jumpdest(1));
        assert!(!code.is_jumpdest(2));
        assert!(code.is_jumpdest(3));
        assert!(!code.is_jumpdest(4));
    }

    #[test]
    fn truncated_push_at_end_is_safe() {
        let code = Bytecode::new(vec![0x7f, 0x5b]);
        assert!(!code.is_jumpdest(1));
        assert_eq!(code.op_at(10), 0);
    }
}
