//! Rough throughput comparison with revm on two workloads.
//!
//! cargo run --release -p evmscope --example bench

use std::time::{Duration, Instant};

use evmscope::{Address, Evm, Transaction, asm};
use revm::context::{Context, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address as RAddress, Bytes, TxKind, U256 as RU256};
use revm::state::{AccountInfo, Bytecode as RBytecode};
use revm::{ExecuteEvm, MainBuilder, MainContext};

const SENDER: u64 = 0xca11e5;
const TARGET: u64 = 0xc0de;

fn workloads() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    // A tight arithmetic loop: 200,000 iterations of ~10 instructions.
    let looped =
        asm::assemble("PUSH 200000 loop: JUMPDEST PUSH 1 SWAP1 SUB DUP1 PUSH 3 MUL POP DUP1 PUSH @loop JUMPI STOP")
            .unwrap();
    // Keccak and memory heavy: hash a growing buffer 20,000 times.
    let hashing = asm::assemble(
        "PUSH 20000 loop: JUMPDEST DUP1 PUSH 64 MSTORE PUSH 96 PUSH0 KECCAK256 PUSH0 MSTORE
         PUSH 1 SWAP1 SUB DUP1 PUSH @loop JUMPI STOP",
    )
    .unwrap();
    vec![("arithmetic loop", looped, vec![]), ("keccak loop", hashing, vec![])]
}

fn time(mut f: impl FnMut() -> u64) -> (Duration, u64) {
    f(); // warm up
    let runs = 5;
    let start = Instant::now();
    let mut gas = 0;
    for _ in 0..runs {
        gas = f();
    }
    (start.elapsed() / runs, gas)
}

fn main() {
    for (name, code, data) in workloads() {
        let tx = Transaction {
            caller: Address::from_low_u64(SENDER),
            to: Some(Address::from_low_u64(TARGET)),
            data: data.clone(),
            gas_limit: 30_000_000,
            ..Default::default()
        };
        let (ours, gas) = time(|| {
            let mut evm = Evm::default();
            evm.state.deploy(Address::from_low_u64(TARGET), code.clone());
            evm.transact(&tx).unwrap().gas_used
        });

        let (theirs, their_gas) = time(|| {
            let mut db = CacheDB::<EmptyDB>::default();
            let bytecode = RBytecode::new_raw(Bytes::from(code.clone()));
            db.insert_account_info(
                RAddress::from(Address::from_low_u64(TARGET).0),
                AccountInfo { code_hash: bytecode.hash_slow(), code: Some(bytecode), nonce: 1, ..Default::default() },
            );
            let mut evm = Context::mainnet()
                .with_db(db)
                .modify_cfg_chained(|c| {
                    c.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
                    c.disable_nonce_check = true;
                })
                .modify_block_chained(|b| b.gas_limit = 30_000_000)
                .build_mainnet();
            let r = evm
                .transact(TxEnv {
                    caller: RAddress::from(Address::from_low_u64(SENDER).0),
                    kind: TxKind::Call(RAddress::from(Address::from_low_u64(TARGET).0)),
                    data: Bytes::from(data.clone()),
                    gas_limit: 30_000_000,
                    value: RU256::ZERO,
                    ..Default::default()
                })
                .unwrap();
            r.result.gas().tx_gas_used()
        });
        assert_eq!(gas, their_gas, "both EVMs must agree on gas");
        let mgas = |d: Duration| gas as f64 / d.as_secs_f64() / 1e6;
        println!(
            "{name:16} {gas:>10} gas   evmscope {:>8.2} ms ({:>6.0} Mgas/s)   revm {:>8.2} ms ({:>6.0} Mgas/s)",
            ours.as_secs_f64() * 1e3,
            mgas(ours),
            theirs.as_secs_f64() * 1e3,
            mgas(theirs)
        );
    }
}
