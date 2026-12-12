//! The per-frame machine state: the word stack, byte-addressed memory and the gas meter.

use crate::primitives::{U256, words};

/// Maximum number of items on the EVM stack.
pub const STACK_LIMIT: usize = 1024;

/// The 1024-deep word stack. Bounds are checked once per instruction (see
/// [`crate::interpreter`]), so individual pushes and pops here cannot fail.
#[derive(Debug, Clone, Default)]
pub struct Stack {
    data: Vec<U256>,
}

impl Stack {
    pub fn new() -> Self {
        Stack { data: Vec::with_capacity(32) }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Items from bottom to top.
    pub fn as_slice(&self) -> &[U256] {
        &self.data
    }

    pub(crate) fn push(&mut self, v: U256) {
        debug_assert!(self.data.len() < STACK_LIMIT);
        self.data.push(v);
    }

    pub(crate) fn pop(&mut self) -> U256 {
        self.data.pop().expect("stack height is checked before each instruction")
    }

    /// The item `n` places below the top (`peek(0)` is the top).
    pub fn peek(&self, n: usize) -> U256 {
        self.data[self.data.len() - 1 - n]
    }

    pub(crate) fn dup(&mut self, n: usize) {
        let v = self.peek(n - 1);
        self.push(v);
    }

    pub(crate) fn swap(&mut self, n: usize) {
        let top = self.data.len() - 1;
        self.data.swap(top, top - n);
    }
}

/// Byte-addressed, word-aligned, zero-initialised memory that only grows.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    data: Vec<u8>,
}

impl Memory {
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Grows memory to at least `size` bytes, rounded up to a whole word.
    pub(crate) fn grow_to(&mut self, size: usize) {
        let size = size.div_ceil(32) * 32;
        if size > self.data.len() {
            self.data.resize(size, 0);
        }
    }

    pub fn slice(&self, offset: usize, len: usize) -> &[u8] {
        if len == 0 { &[] } else { &self.data[offset..offset + len] }
    }

    pub(crate) fn write(&mut self, offset: usize, bytes: &[u8]) {
        self.data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Copies `len` bytes of `src` starting at `src_offset` into memory at `offset`,
    /// padding with zeros past the end of `src` (the rule for every `*COPY` opcode).
    pub(crate) fn write_padded(&mut self, offset: usize, src: &[u8], src_offset: U256, len: usize) {
        if len == 0 {
            return;
        }
        let dst = &mut self.data[offset..offset + len];
        let start = usize::try_from(src_offset).unwrap_or(usize::MAX);
        if start >= src.len() {
            dst.fill(0);
            return;
        }
        let available = (src.len() - start).min(len);
        dst[..available].copy_from_slice(&src[start..start + available]);
        dst[available..].fill(0);
    }

    pub(crate) fn copy_within(&mut self, src: usize, dst: usize, len: usize) {
        if len > 0 {
            self.data.copy_within(src..src + len, dst);
        }
    }
}

/// Total gas for a memory of `words` words: `3·w + w²/512`.
pub fn memory_gas(words: u64) -> u64 {
    3 * words + words * words / 512
}

/// Gas left in a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gas {
    pub limit: u64,
    pub remaining: u64,
}

impl Gas {
    pub fn new(limit: u64) -> Self {
        Gas { limit, remaining: limit }
    }

    pub fn used(&self) -> u64 {
        self.limit - self.remaining
    }

    /// Deducts `amount`; returns `false` (leaving gas untouched) when there is not enough.
    #[must_use]
    pub fn charge(&mut self, amount: u64) -> bool {
        match self.remaining.checked_sub(amount) {
            Some(rest) => {
                self.remaining = rest;
                true
            }
            None => false,
        }
    }
}

/// Converts a `(offset, len)` pair from the stack into a checked byte range, as used by
/// every instruction that touches memory. Ranges that could never be paid for are rejected.
pub fn mem_range(offset: U256, len: U256) -> Option<(usize, usize)> {
    if len.is_zero() {
        return Some((0, 0));
    }
    // 2^32 bytes of memory would cost more than 2^50 gas, far beyond any block.
    const MAX: u64 = u32::MAX as u64;
    let offset = u64::try_from(offset).ok().filter(|&o| o <= MAX)?;
    let len = u64::try_from(len).ok().filter(|&l| l <= MAX)?;
    Some((offset as usize, len as usize))
}

/// Gas to copy `len` bytes: 3 per word.
pub fn copy_gas(len: usize) -> u64 {
    3 * words(len as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_gas_is_quadratic() {
        assert_eq!(memory_gas(1), 3);
        assert_eq!(memory_gas(32), 98);
        assert_eq!(memory_gas(1024), 3 * 1024 + 2048);
    }

    #[test]
    fn padded_copy_zero_fills() {
        let mut m = Memory::default();
        m.grow_to(8);
        m.write(0, &[9; 8]);
        m.write_padded(0, &[1, 2, 3], U256::from(1), 5);
        assert_eq!(&m.as_slice()[..6], &[2, 3, 0, 0, 0, 9]);
        m.write_padded(0, &[1, 2, 3], U256::MAX, 2);
        assert_eq!(&m.as_slice()[..2], &[0, 0]);
    }

    #[test]
    fn huge_ranges_are_rejected() {
        assert_eq!(mem_range(U256::MAX, U256::ZERO), Some((0, 0)));
        assert_eq!(mem_range(U256::MAX, U256::from(1)), None);
        assert_eq!(mem_range(U256::from(64), U256::from(32)), Some((64, 32)));
    }
}
