//! In-memory world state with a journal, so any call frame can be rolled back.
//!
//! Every mutation during a transaction appends an entry describing how to undo it.
//! A call frame takes a [`Checkpoint`] (the journal length) when it starts; if the
//! frame reverts or halts, entries are undone in reverse order back to that point.
//! Committing is free: the entries stay, because an outer frame may still revert.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Serialize;

use crate::bytecode::Bytecode;
use crate::primitives::{Address, B256, U256};

/// One account in the world state.
#[derive(Debug, Clone, Default)]
pub struct Account {
    pub balance: U256,
    pub nonce: u64,
    pub code: Arc<Bytecode>,
    /// Non-zero storage slots only.
    pub storage: BTreeMap<U256, U256>,
}

impl Account {
    /// "Empty" in the EIP-161 sense: no code, zero nonce and zero balance.
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code.is_empty()
    }
}

/// An event emitted by `LOG0..LOG4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Log {
    pub address: Address,
    #[serde(serialize_with = "ser_topics")]
    pub topics: Vec<B256>,
    #[serde(serialize_with = "ser_bytes")]
    pub data: Vec<u8>,
}

fn ser_topics<S: serde::Serializer>(topics: &[B256], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(topics.iter().map(|t| crate::primitives::hex::encode_prefixed(t)))
}

pub(crate) fn ser_bytes<S: serde::Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&crate::primitives::hex::encode_prefixed(b))
}

/// A position in the journal that a frame can be reverted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint(usize);

#[derive(Debug, Clone)]
enum Entry {
    NewAccount(Address),
    Balance(Address, U256),
    Nonce(Address, u64),
    Code(Address, Arc<Bytecode>),
    Storage(Address, U256, U256),
    Transient(Address, U256, U256),
    WarmAccount(Address),
    WarmSlot(Address, U256),
    Refund(i64),
    Log,
    Created(Address),
    Destroyed(Address),
}

/// The world state plus everything scoped to the current transaction.
#[derive(Debug, Clone, Default)]
pub struct State {
    accounts: BTreeMap<Address, Account>,
    // Transaction-scoped data, reset by `begin_tx`.
    original: BTreeMap<(Address, U256), U256>,
    transient: BTreeMap<(Address, U256), U256>,
    warm_accounts: BTreeSet<Address>,
    warm_slots: BTreeSet<(Address, U256)>,
    refund: i64,
    logs: Vec<Log>,
    created: BTreeSet<Address>,
    destroyed: BTreeSet<Address>,
    journal: Vec<Entry>,
}

impl State {
    pub fn new() -> Self {
        Self::default()
    }

    // ---- Setup (outside transactions, not journaled) ----

    /// Inserts or replaces an account wholesale. Used to set up genesis state.
    pub fn insert_account(&mut self, address: Address, account: Account) {
        self.accounts.insert(address, account);
    }

    /// Convenience: deploys `code` at `address` with nonce 1.
    pub fn deploy(&mut self, address: Address, code: Vec<u8>) {
        let acc = self.accounts.entry(address).or_default();
        acc.code = Arc::new(Bytecode::new(code));
        acc.nonce = acc.nonce.max(1);
    }

    /// Convenience: sets a balance directly.
    pub fn fund(&mut self, address: Address, balance: U256) {
        self.accounts.entry(address).or_default().balance = balance;
    }

    /// Convenience: sets a storage slot directly.
    pub fn set_storage(&mut self, address: Address, key: U256, value: U256) {
        let acc = self.accounts.entry(address).or_default();
        if value.is_zero() {
            acc.storage.remove(&key);
        } else {
            acc.storage.insert(key, value);
        }
    }

    // ---- Reads ----

    pub fn accounts(&self) -> &BTreeMap<Address, Account> {
        &self.accounts
    }

    pub fn account(&self, address: &Address) -> Option<&Account> {
        self.accounts.get(address)
    }

    pub fn balance(&self, address: &Address) -> U256 {
        self.accounts.get(address).map_or(U256::ZERO, |a| a.balance)
    }

    pub fn nonce(&self, address: &Address) -> u64 {
        self.accounts.get(address).map_or(0, |a| a.nonce)
    }

    pub fn code(&self, address: &Address) -> Arc<Bytecode> {
        self.accounts.get(address).map(|a| a.code.clone()).unwrap_or_default()
    }

    /// `EXTCODEHASH` semantics: zero for empty or missing accounts.
    pub fn code_hash(&self, address: &Address) -> B256 {
        match self.accounts.get(address) {
            Some(a) if !a.is_empty() => a.code.hash(),
            _ => [0; 32],
        }
    }

    /// Missing or EIP-161 empty.
    pub fn is_empty(&self, address: &Address) -> bool {
        self.accounts.get(address).is_none_or(Account::is_empty)
    }

    pub fn sload(&self, address: &Address, key: U256) -> U256 {
        self.accounts.get(address).and_then(|a| a.storage.get(&key)).copied().unwrap_or(U256::ZERO)
    }

    /// The value a slot had when the current transaction started.
    pub fn original(&self, address: &Address, key: U256) -> U256 {
        self.original.get(&(*address, key)).copied().unwrap_or_else(|| self.sload(address, key))
    }

    pub fn tload(&self, address: &Address, key: U256) -> U256 {
        self.transient.get(&(*address, key)).copied().unwrap_or(U256::ZERO)
    }

    pub fn is_warm_account(&self, address: &Address) -> bool {
        self.warm_accounts.contains(address)
    }

    pub fn is_warm_slot(&self, address: &Address, key: U256) -> bool {
        self.warm_slots.contains(&(*address, key))
    }

    pub fn refund(&self) -> i64 {
        self.refund
    }

    pub fn logs(&self) -> &[Log] {
        &self.logs
    }

    pub fn was_created_in_tx(&self, address: &Address) -> bool {
        self.created.contains(address)
    }

    // ---- Journaled writes ----

    fn account_mut(&mut self, address: Address) -> &mut Account {
        if !self.accounts.contains_key(&address) {
            self.journal.push(Entry::NewAccount(address));
        }
        self.accounts.entry(address).or_default()
    }

    /// Marks an account warm. Returns `true` if it was cold (EIP-2929).
    pub fn warm_account(&mut self, address: Address) -> bool {
        let was_cold = self.warm_accounts.insert(address);
        if was_cold {
            self.journal.push(Entry::WarmAccount(address));
        }
        was_cold
    }

    /// Marks a storage slot warm. Returns `true` if it was cold (EIP-2929).
    pub fn warm_slot(&mut self, address: Address, key: U256) -> bool {
        let was_cold = self.warm_slots.insert((address, key));
        if was_cold {
            self.journal.push(Entry::WarmSlot(address, key));
        }
        was_cold
    }

    pub fn sstore(&mut self, address: Address, key: U256, value: U256) {
        let current = self.sload(&address, key);
        self.original.entry((address, key)).or_insert(current);
        if current == value {
            return;
        }
        let acc = self.account_mut(address);
        if value.is_zero() {
            acc.storage.remove(&key);
        } else {
            acc.storage.insert(key, value);
        }
        // Pushed after any `NewAccount` entry so undo order is storage first, then account.
        self.journal.push(Entry::Storage(address, key, current));
    }

    pub fn tstore(&mut self, address: Address, key: U256, value: U256) {
        let prev = self.tload(&address, key);
        if prev == value {
            return;
        }
        self.journal.push(Entry::Transient(address, key, prev));
        if value.is_zero() {
            self.transient.remove(&(address, key));
        } else {
            self.transient.insert((address, key), value);
        }
    }

    pub fn add_refund(&mut self, delta: i64) {
        if delta != 0 {
            self.journal.push(Entry::Refund(self.refund));
            self.refund += delta;
        }
    }

    pub fn log(&mut self, log: Log) {
        self.journal.push(Entry::Log);
        self.logs.push(log);
    }

    /// Sets a balance inside a transaction (journaled).
    pub fn set_balance(&mut self, address: Address, balance: U256) {
        let prev = self.balance(&address);
        if prev == balance {
            return;
        }
        let acc = self.account_mut(address);
        acc.balance = balance;
        self.journal.push(Entry::Balance(address, prev));
    }

    /// Moves `value` wei. Returns `false`, changing nothing, if `from` cannot afford it.
    /// Zero-value transfers never create accounts.
    pub fn transfer(&mut self, from: Address, to: Address, value: U256) -> bool {
        let from_balance = self.balance(&from);
        if from_balance < value {
            return false;
        }
        if value.is_zero() || from == to {
            return true;
        }
        self.set_balance(from, from_balance - value);
        let to_balance = self.balance(&to);
        self.set_balance(to, to_balance + value);
        true
    }

    /// Adds wei out of thin air (used for setup and fee crediting).
    pub fn mint(&mut self, to: Address, value: U256) {
        let b = self.balance(&to);
        self.set_balance(to, b.saturating_add(value));
    }

    pub fn bump_nonce(&mut self, address: Address) {
        let prev = self.nonce(&address);
        self.account_mut(address).nonce = prev + 1;
        self.journal.push(Entry::Nonce(address, prev));
    }

    /// Turns `address` into a fresh contract account (nonce 1 per EIP-161) and records
    /// that it was created in this transaction (needed for EIP-6780 `SELFDESTRUCT`).
    pub fn create_account(&mut self, address: Address) {
        let prev = self.nonce(&address);
        self.account_mut(address).nonce = 1;
        self.journal.push(Entry::Nonce(address, prev));
        if self.created.insert(address) {
            self.journal.push(Entry::Created(address));
        }
    }

    pub fn set_code(&mut self, address: Address, code: Vec<u8>) {
        let acc = self.account_mut(address);
        let prev = std::mem::replace(&mut acc.code, Arc::new(Bytecode::new(code)));
        self.journal.push(Entry::Code(address, prev));
    }

    /// `SELFDESTRUCT` under EIP-6780: the balance always moves to `beneficiary`, but the
    /// account is only deleted if it was created in this same transaction.
    pub fn selfdestruct(&mut self, address: Address, beneficiary: Address) {
        let balance = self.balance(&address);
        if self.created.contains(&address) {
            if beneficiary != address {
                let b = self.balance(&beneficiary);
                self.set_balance(beneficiary, b + balance);
            }
            self.set_balance(address, U256::ZERO);
            if self.destroyed.insert(address) {
                self.journal.push(Entry::Destroyed(address));
            }
        } else if beneficiary != address {
            self.transfer(address, beneficiary, balance);
        }
    }

    // ---- Checkpoints ----

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint(self.journal.len())
    }

    /// Undoes every change made since `cp`.
    pub fn revert_to(&mut self, cp: Checkpoint) {
        while self.journal.len() > cp.0 {
            match self.journal.pop().expect("journal is longer than the checkpoint") {
                Entry::NewAccount(a) => {
                    self.accounts.remove(&a);
                }
                Entry::Balance(a, prev) => self.accounts.get_mut(&a).expect("journaled account").balance = prev,
                Entry::Nonce(a, prev) => self.accounts.get_mut(&a).expect("journaled account").nonce = prev,
                Entry::Code(a, prev) => self.accounts.get_mut(&a).expect("journaled account").code = prev,
                Entry::Storage(a, key, prev) => {
                    let acc = self.accounts.get_mut(&a).expect("journaled account");
                    if prev.is_zero() {
                        acc.storage.remove(&key);
                    } else {
                        acc.storage.insert(key, prev);
                    }
                }
                Entry::Transient(a, key, prev) => {
                    if prev.is_zero() {
                        self.transient.remove(&(a, key));
                    } else {
                        self.transient.insert((a, key), prev);
                    }
                }
                Entry::WarmAccount(a) => {
                    self.warm_accounts.remove(&a);
                }
                Entry::WarmSlot(a, key) => {
                    self.warm_slots.remove(&(a, key));
                }
                Entry::Refund(prev) => self.refund = prev,
                Entry::Log => {
                    self.logs.pop();
                }
                Entry::Created(a) => {
                    self.created.remove(&a);
                }
                Entry::Destroyed(a) => {
                    self.destroyed.remove(&a);
                }
            }
        }
    }

    // ---- Transaction boundaries ----

    /// Clears everything scoped to a single transaction.
    pub fn begin_tx(&mut self) {
        self.original.clear();
        self.transient.clear();
        self.warm_accounts.clear();
        self.warm_slots.clear();
        self.refund = 0;
        self.logs.clear();
        self.created.clear();
        self.destroyed.clear();
        self.journal.clear();
    }

    /// Applies end-of-transaction rules: deletes self-destructed accounts and accounts left
    /// empty (EIP-161), drops transient storage, and returns the logs.
    pub fn end_tx(&mut self) -> Vec<Log> {
        for a in std::mem::take(&mut self.destroyed) {
            self.accounts.remove(&a);
        }
        self.accounts.retain(|_, a| !(a.is_empty() && a.storage.is_empty()));
        self.transient.clear();
        self.journal.clear();
        std::mem::take(&mut self.logs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u64) -> Address {
        Address::from_low_u64(n)
    }

    #[test]
    fn revert_undoes_everything_after_checkpoint() {
        let mut s = State::new();
        s.fund(addr(1), U256::from(100));
        s.begin_tx();
        s.sstore(addr(1), U256::from(1), U256::from(5));
        let cp = s.checkpoint();
        assert!(s.transfer(addr(1), addr(2), U256::from(40)));
        s.sstore(addr(1), U256::from(1), U256::from(9));
        s.warm_account(addr(3));
        s.add_refund(4800);
        s.revert_to(cp);
        assert_eq!(s.balance(&addr(1)), U256::from(100));
        assert!(s.account(&addr(2)).is_none(), "account created after checkpoint is removed");
        assert_eq!(s.sload(&addr(1), U256::from(1)), U256::from(5));
        assert_eq!(s.original(&addr(1), U256::ZERO), U256::ZERO);
        assert_eq!(s.original(&addr(1), U256::from(1)), U256::ZERO, "original survives reverts");
        assert!(!s.is_warm_account(&addr(3)));
        assert_eq!(s.refund(), 0);
    }

    #[test]
    fn transfer_fails_without_funds() {
        let mut s = State::new();
        s.fund(addr(1), U256::from(10));
        assert!(!s.transfer(addr(1), addr(2), U256::from(11)));
        assert_eq!(s.balance(&addr(1)), U256::from(10));
    }

    #[test]
    fn selfdestruct_only_deletes_accounts_created_in_the_same_tx() {
        let mut s = State::new();
        s.deploy(addr(1), vec![0x00]);
        s.fund(addr(1), U256::from(7));
        s.begin_tx();
        s.selfdestruct(addr(1), addr(9));
        s.create_account(addr(2));
        s.mint(addr(2), U256::from(3));
        s.selfdestruct(addr(2), addr(2));
        s.end_tx();
        assert!(s.account(&addr(1)).is_some(), "old contract survives (EIP-6780)");
        assert_eq!(s.balance(&addr(9)), U256::from(7));
        assert!(s.account(&addr(2)).is_none(), "new contract is deleted and its ether burned");
    }
}
