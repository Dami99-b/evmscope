//! Differential testing harness: runs the same scenario on evmscope and on revm (the EVM
//! used by reth and Foundry) and compares every observable result.

#![allow(dead_code)]

use std::collections::BTreeMap;

use evmscope as ev;
use revm::context::{BlockEnv as RBlockEnv, Context, TxEnv};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::result::{ExecutionResult, Output};
use revm::database::{AccountState, CacheDB, EmptyDB};
use revm::primitives::eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN;
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address as RAddress, B256 as RB256, Bytes, TxKind, U256 as RU256};
use revm::state::{AccountInfo, Bytecode as RBytecode};
use revm::{ExecuteCommitEvm, MainBuilder, MainContext};

/// An account in the pre-state.
#[derive(Debug, Clone)]
pub struct Acct {
    pub address: ev::Address,
    pub balance: ev::U256,
    pub nonce: u64,
    pub code: Vec<u8>,
    pub storage: Vec<(ev::U256, ev::U256)>,
}

impl Acct {
    pub fn eoa(address: ev::Address, balance: u128) -> Self {
        Acct { address, balance: ev::U256::from(balance), nonce: 0, code: Vec::new(), storage: Vec::new() }
    }

    pub fn contract(address: ev::Address, code: Vec<u8>) -> Self {
        Acct { address, balance: ev::U256::ZERO, nonce: 1, code, storage: Vec::new() }
    }
}

/// A pre-state plus a list of transactions executed in order.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub accounts: Vec<Acct>,
    pub txs: Vec<ev::Transaction>,
}

/// Everything observable about one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: &'static str,
    pub gas_used: u64,
    pub refund: u64,
    pub output: String,
    pub logs: Vec<(String, Vec<String>, String)>,
    pub created: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountView {
    pub balance: String,
    pub nonce: u64,
    pub code: String,
    pub storage: BTreeMap<String, String>,
}

pub type StateView = BTreeMap<String, AccountView>;

fn hx(b: &[u8]) -> String {
    ev::hex::encode_prefixed(b)
}

fn word(v: RU256) -> String {
    format!("{v:#x}")
}

fn eword(v: ev::U256) -> String {
    format!("{v:#x}")
}

fn ra(a: ev::Address) -> RAddress {
    RAddress::from(a.0)
}

fn ru(v: ev::U256) -> RU256 {
    RU256::from_be_bytes(v.to_be_bytes::<32>())
}

/// The block both EVMs run in.
pub fn block() -> ev::BlockEnv {
    ev::BlockEnv::default()
}

pub fn run_evmscope(s: &Scenario) -> (Vec<Outcome>, StateView) {
    let mut state = ev::State::new();
    for a in &s.accounts {
        let mut acc = ev::Account { balance: a.balance, nonce: a.nonce, ..Default::default() };
        acc.code = std::sync::Arc::new(ev::Bytecode::new(a.code.clone()));
        for (k, v) in &a.storage {
            if v.is_zero() {
                acc.storage.remove(k);
            } else {
                acc.storage.insert(*k, *v);
            }
        }
        state.insert_account(a.address, acc);
    }
    let mut evm = ev::Evm::new(state, block());
    let mut outcomes = Vec::new();
    for tx in &s.txs {
        outcomes.push(match evm.transact(tx) {
            Err(_) => Outcome {
                status: "invalid",
                gas_used: 0,
                refund: 0,
                output: String::new(),
                logs: vec![],
                created: None,
            },
            Ok(r) => Outcome {
                status: match r.status {
                    ev::ExitStatus::Revert => "revert",
                    ev::ExitStatus::Halt(_) => "halt",
                    _ => "success",
                },
                gas_used: r.gas_used,
                refund: r.gas_refunded,
                output: hx(&r.output),
                logs: r
                    .logs
                    .iter()
                    .map(|l| (l.address.to_string(), l.topics.iter().map(|t| hx(t)).collect(), hx(&l.data)))
                    .collect(),
                created: r.created.map(|a| a.to_string()),
            },
        });
    }
    let mut view = StateView::new();
    for (addr, acc) in evm.state.accounts() {
        if acc.is_empty() && acc.storage.is_empty() {
            continue;
        }
        view.insert(
            addr.to_string(),
            AccountView {
                balance: eword(acc.balance),
                nonce: acc.nonce,
                code: hx(acc.code.bytes()),
                storage: acc.storage.iter().map(|(k, v)| (eword(*k), eword(*v))).collect(),
            },
        );
    }
    (outcomes, view)
}

pub fn run_revm(s: &Scenario) -> (Vec<Outcome>, StateView) {
    let b = block();
    let mut db = CacheDB::<EmptyDB>::default();
    for a in &s.accounts {
        let code = RBytecode::new_raw(Bytes::from(a.code.clone()));
        let info = AccountInfo {
            balance: ru(a.balance),
            nonce: a.nonce,
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        };
        db.insert_account_info(ra(a.address), info);
        for (k, v) in &a.storage {
            db.insert_account_storage(ra(a.address), ru(*k), ru(*v)).unwrap();
        }
    }
    for n in b.number - 256..b.number {
        db.cache.block_hashes.insert(RU256::from(n), RB256::from(b.block_hash(n)));
    }
    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|c| {
            c.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
            c.chain_id = b.chain_id;
            c.disable_nonce_check = true;
        })
        .with_block(RBlockEnv {
            number: RU256::from(b.number),
            beneficiary: ra(b.coinbase),
            timestamp: RU256::from(b.timestamp),
            gas_limit: b.gas_limit,
            basefee: b.basefee.to::<u64>(),
            difficulty: RU256::ZERO,
            prevrandao: Some(RB256::from(b.prevrandao.to_be_bytes::<32>())),
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice::new(0, BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN)),
            slot_num: 0,
        })
        .build_mainnet();

    let mut outcomes = Vec::new();
    for tx in &s.txs {
        let rtx = TxEnv {
            tx_type: if tx.access_list.is_empty() { 0 } else { 1 },
            caller: ra(tx.caller),
            gas_limit: tx.gas_limit,
            gas_price: tx.gas_price.to::<u128>(),
            kind: match tx.to {
                Some(to) => TxKind::Call(ra(to)),
                None => TxKind::Create,
            },
            value: ru(tx.value),
            data: Bytes::from(tx.data.clone()),
            nonce: 0,
            chain_id: Some(b.chain_id),
            access_list: tx
                .access_list
                .iter()
                .map(|(a, keys)| revm::context::transaction::AccessListItem {
                    address: ra(*a),
                    storage_keys: keys.iter().map(|k| RB256::from(k.to_be_bytes::<32>())).collect(),
                })
                .collect::<Vec<_>>()
                .into(),
            ..Default::default()
        };
        outcomes.push(match evm.transact_commit(rtx) {
            Err(_) => Outcome {
                status: "invalid",
                gas_used: 0,
                refund: 0,
                output: String::new(),
                logs: vec![],
                created: None,
            },
            Ok(result) => {
                let logs = result
                    .logs()
                    .iter()
                    .map(|l| {
                        (
                            format!("{:#x}", l.address),
                            l.topics().iter().map(|t| hx(t.as_slice())).collect(),
                            hx(&l.data.data),
                        )
                    })
                    .collect();
                match result {
                    ExecutionResult::Success { gas, output, .. } => {
                        let (output, created) = match output {
                            Output::Call(b) => (b, None),
                            Output::Create(b, a) => (b, a.map(|a| format!("{a:#x}"))),
                        };
                        Outcome {
                            status: "success",
                            gas_used: gas.tx_gas_used(),
                            refund: gas.final_refunded(),
                            output: hx(&output),
                            logs,
                            created,
                        }
                    }
                    ExecutionResult::Revert { gas, output, .. } => Outcome {
                        status: "revert",
                        gas_used: gas.tx_gas_used(),
                        refund: gas.final_refunded(),
                        output: hx(&output),
                        logs,
                        created: None,
                    },
                    ExecutionResult::Halt { gas, .. } => Outcome {
                        status: "halt",
                        gas_used: gas.tx_gas_used(),
                        refund: gas.final_refunded(),
                        output: hx(&[]),
                        logs,
                        created: None,
                    },
                }
            }
        });
    }

    let mut view = StateView::new();
    for (addr, acc) in &evm.ctx.journaled_state.database.cache.accounts {
        if matches!(acc.account_state, AccountState::NotExisting) {
            continue;
        }
        let storage: BTreeMap<String, String> =
            acc.storage.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (word(*k), word(*v))).collect();
        let code = acc.info.code.as_ref().map(|c| c.original_bytes().to_vec()).unwrap_or_default();
        if acc.info.balance.is_zero() && acc.info.nonce == 0 && code.is_empty() && storage.is_empty() {
            continue;
        }
        view.insert(
            format!("{addr:#x}"),
            AccountView { balance: word(acc.info.balance), nonce: acc.info.nonce, code: hx(&code), storage },
        );
    }
    (outcomes, view)
}

/// Runs a scenario on both EVMs and panics with a readable report if anything differs.
pub fn assert_same(s: &Scenario) {
    let (ours, our_state) = run_evmscope(s);
    let (theirs, their_state) = run_revm(s);
    if ours != theirs || our_state != their_state {
        let mut report = String::from("evmscope and revm disagree\n");
        for (i, a) in s.accounts.iter().filter(|a| !a.code.is_empty()).enumerate() {
            report.push_str(&format!("contract {i} at {}:\n{}\n", a.address, ev::asm::listing(&a.code)));
        }
        for (i, (o, t)) in ours.iter().zip(&theirs).enumerate() {
            if o != t {
                report.push_str(&format!("tx {i}:\n  evmscope: {o:?}\n  revm:     {t:?}\n"));
            }
        }
        if our_state != their_state {
            for key in our_state.keys().chain(their_state.keys()) {
                let (a, b) = (our_state.get(key), their_state.get(key));
                if a != b {
                    report.push_str(&format!("account {key}:\n  evmscope: {a:?}\n  revm:     {b:?}\n"));
                }
            }
        }
        panic!("{report}");
    }
}

/// A transaction calling `to` with generous defaults.
pub fn call(caller: ev::Address, to: ev::Address, data: Vec<u8>) -> ev::Transaction {
    ev::Transaction { caller, to: Some(to), data, gas_limit: 3_000_000, ..Default::default() }
}

/// A contract-creation transaction.
pub fn create(caller: ev::Address, init_code: Vec<u8>) -> ev::Transaction {
    ev::Transaction { caller, to: None, data: init_code, gas_limit: 3_000_000, ..Default::default() }
}
