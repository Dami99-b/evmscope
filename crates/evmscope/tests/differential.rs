//! evmscope vs revm: hand-written scenarios for tricky rules, plus property-based fuzzing
//! with randomly generated contracts. Any difference in gas, output, logs, refunds or final
//! state fails the test.

mod common;

use common::{Acct, Scenario, assert_same, call, create};
use evmscope::opcode::*;
use evmscope::{Address, Transaction, U256, asm::assemble, hex};
use proptest::prelude::*;

const SENDER: u64 = 0xca11e5;
const A: u64 = 0xaaaa;
const B: u64 = 0xbbbb;
const C: u64 = 0xcccc;

fn addr(n: u64) -> Address {
    Address::from_low_u64(n)
}

fn asm(src: &str) -> Vec<u8> {
    assemble(src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn rich_caller() -> Acct {
    Acct::eoa(addr(SENDER), 10u128.pow(24))
}

/// Init code that deploys `runtime`.
fn deployer(runtime: &[u8]) -> Vec<u8> {
    asm(&format!(
        "PUSH @end - @rt PUSH @rt PUSH0 CODECOPY PUSH @end - @rt PUSH0 RETURN rt: .bytes {} end:",
        hex::encode_prefixed(runtime)
    ))
}

fn single(code: Vec<u8>, data: Vec<u8>) -> Scenario {
    Scenario {
        accounts: vec![rich_caller(), Acct::contract(addr(A), code)],
        txs: vec![call(addr(SENDER), addr(A), data)],
    }
}

fn interesting_values() -> Vec<U256> {
    let mut v: Vec<U256> = [0u64, 1, 2, 3, 7, 31, 32, 0x7f, 0x80, 0xff, 0x100].iter().map(|&n| U256::from(n)).collect();
    v.push(U256::MAX);
    v.push(U256::MAX - U256::from(1));
    v.push(U256::from(1) << 255);
    v.push((U256::from(1) << 255) - U256::from(1));
    v.push((U256::from(1) << 255) + U256::from(1));
    v.push(U256::from(1) << 128);
    v.push(U256::from_be_bytes(evmscope::keccak256(b"evmscope")));
    v
}

fn push(v: U256) -> Vec<u8> {
    let n = v.bit_len().div_ceil(8);
    if n == 0 {
        return vec![PUSH0];
    }
    let mut out = vec![PUSH1 + n as u8 - 1];
    out.extend_from_slice(&v.to_be_bytes::<32>()[32 - n..]);
    out
}

#[test]
fn arithmetic_matches_on_boundary_values() {
    let values = interesting_values();
    let binary =
        [ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, EXP, SIGNEXTEND, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR];
    let mut accounts = vec![rich_caller()];
    let mut txs = Vec::new();
    for (i, op) in binary.iter().enumerate() {
        // Every (a, b) pair: compute, then store the result in memory; return all of it.
        let mut code = Vec::new();
        let mut slot = 0u64;
        for a in &values {
            for b in &values {
                code.extend(push(*b));
                code.extend(push(*a));
                code.push(*op);
                code.extend(push(U256::from(slot * 32)));
                code.push(MSTORE);
                slot += 1;
            }
        }
        code.extend(push(U256::from(slot * 32)));
        code.extend([PUSH0, RETURN]);
        let at = addr(0x1000 + i as u64);
        accounts.push(Acct::contract(at, code));
        txs.push(call(addr(SENDER), at, vec![]));
    }
    for (i, op) in [ADDMOD, MULMOD].iter().enumerate() {
        let mut code = Vec::new();
        let mut slot = 0u64;
        for a in values.iter().step_by(2) {
            for b in values.iter().step_by(3) {
                for n in values.iter().step_by(2) {
                    code.extend(push(*n));
                    code.extend(push(*b));
                    code.extend(push(*a));
                    code.push(*op);
                    code.extend(push(U256::from(slot * 32)));
                    code.push(MSTORE);
                    slot += 1;
                }
            }
        }
        code.extend(push(U256::from(slot * 32)));
        code.extend([PUSH0, RETURN]);
        let at = addr(0x2000 + i as u64);
        accounts.push(Acct::contract(at, code));
        txs.push(call(addr(SENDER), at, vec![]));
    }
    assert_same(&Scenario { accounts, txs });
}

#[test]
fn sstore_gas_and_refunds_follow_eip2200_and_eip3529() {
    // The bytecode table from EIP-2200, each run with original value 0, 1 and 2.
    let cases = [
        "60006000556000600055",
        "60006000556001600055",
        "60016000556000600055",
        "60016000556002600055",
        "60016000556001600055",
        "60006000556002600055",
        "60026000556000600055",
        "60026000556003600055",
        "60026000556001600055",
        "60026000556002600055",
        "60016000556000600055",
        "600160005560006000556001600055",
        "600060005560016000556000600055",
    ];
    for code in cases {
        for original in [0u64, 1, 2] {
            let mut contract = Acct::contract(addr(A), hex::decode(code).unwrap());
            contract.storage = vec![(U256::ZERO, U256::from(original))];
            let s = Scenario {
                accounts: vec![rich_caller(), contract],
                txs: vec![call(addr(SENDER), addr(A), vec![]), call(addr(SENDER), addr(A), vec![])],
            };
            assert_same(&s);
        }
    }
}

#[test]
fn calls_delegatecalls_and_staticcalls() {
    // B records its context, emits an event and echoes its calldata.
    let b = asm("CALLVALUE PUSH0 SSTORE  CALLER PUSH 1 SSTORE  ADDRESS PUSH 2 SSTORE
         CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
         PUSH 0xbeef PUSH 0x42 PUSH 32 PUSH0 LOG2
         CALLDATASIZE PUSH0 RETURN");
    let a = asm("PUSH 0x1122334455 PUSH0 MSTORE
         PUSH 32 PUSH 64 PUSH 32 PUSH0 PUSH 5 PUSH 0xbbbb GAS CALL PUSH 10 SSTORE
         PUSH 32 PUSH 96 PUSH 32 PUSH0 PUSH 0xbbbb GAS STATICCALL PUSH 11 SSTORE
         PUSH 32 PUSH 128 PUSH 32 PUSH0 PUSH 0xbbbb GAS DELEGATECALL PUSH 12 SSTORE
         PUSH0 PUSH0 PUSH0 PUSH0 PUSH 1 PUSH 0xbbbb GAS CALLCODE PUSH 13 SSTORE
         RETURNDATASIZE PUSH 14 SSTORE
         PUSH 160 PUSH0 RETURN");
    let mut ca = Acct::contract(addr(A), a);
    ca.balance = U256::from(100);
    let s = Scenario {
        accounts: vec![rich_caller(), ca, Acct::contract(addr(B), b)],
        txs: vec![Transaction { value: U256::from(7), ..call(addr(SENDER), addr(A), vec![1, 2, 3]) }],
    };
    assert_same(&s);
}

#[test]
fn reverts_roll_back_nested_state_and_return_data() {
    let c = asm("PUSH 1 PUSH0 SSTORE PUSH 0xdead PUSH0 MSTORE PUSH 0xfeed PUSH 7 PUSH0 LOG1 PUSH 32 PUSH0 REVERT");
    let b = asm("PUSH 9 PUSH 1 SSTORE
         PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0xcccc GAS CALL PUSH 2 SSTORE
         RETURNDATASIZE PUSH0 PUSH0 RETURNDATACOPY
         PUSH 32 PUSH0 REVERT");
    let a = asm("PUSH 32 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0xbbbb GAS CALL PUSH 3 SSTORE
         PUSH0 MLOAD PUSH 4 SSTORE
         RETURNDATASIZE PUSH 5 SSTORE
         PUSH 64 PUSH 0 PUSH 0 RETURNDATACOPY");
    let s = Scenario {
        accounts: vec![
            rich_caller(),
            Acct::contract(addr(A), a),
            Acct::contract(addr(B), b),
            Acct::contract(addr(C), c),
        ],
        txs: vec![call(addr(SENDER), addr(A), vec![])],
    };
    assert_same(&s);
}

#[test]
fn create_create2_and_collisions() {
    let runtime = asm("PUSH 0x2a PUSH0 MSTORE PUSH 32 PUSH0 RETURN");
    let init = deployer(&runtime);
    let a = asm(&format!(
        "PUSH @e - @i PUSH @i PUSH0 CODECOPY
         PUSH @e - @i PUSH0 PUSH 3 CREATE DUP1 PUSH0 SSTORE
         PUSH 32 PUSH 64 PUSH0 PUSH0 PUSH0 DUP6 GAS CALL POP PUSH 64 MLOAD PUSH 1 SSTORE
         PUSH 0x5a17 PUSH @e - @i PUSH0 PUSH0 CREATE2 PUSH 2 SSTORE
         PUSH 0x5a17 PUSH @e - @i PUSH0 PUSH0 CREATE2 PUSH 3 SSTORE
         RETURNDATASIZE PUSH 4 SSTORE
         PUSH 1 PUSH0 PUSH0 CREATE PUSH 5 SSTORE
         STOP
         i: .bytes {} e:",
        hex::encode_prefixed(&init)
    ));
    let mut ca = Acct::contract(addr(A), a);
    ca.balance = U256::from(10);
    let s = Scenario { accounts: vec![rich_caller(), ca], txs: vec![call(addr(SENDER), addr(A), vec![])] };
    assert_same(&s);
}

#[test]
fn contract_creation_transactions() {
    let runtime = asm("PUSH0 CALLDATALOAD PUSH 1 ADD PUSH0 SSTORE STOP");
    let s = Scenario {
        accounts: vec![rich_caller()],
        txs: vec![
            create(addr(SENDER), deployer(&runtime)),
            call(addr(SENDER), evmscope::create_address(addr(SENDER), 0), vec![0; 32]),
            // Init code that reverts, then init code returning 0xEF-prefixed code (EIP-3541).
            create(addr(SENDER), asm("PUSH 1 PUSH0 SSTORE PUSH0 PUSH0 REVERT")),
            create(addr(SENDER), asm("PUSH 0xef PUSH0 MSTORE8 PUSH 1 PUSH0 RETURN")),
        ],
    };
    assert_same(&s);
}

#[test]
fn selfdestruct_follows_eip6780() {
    let doomed = asm("PUSH 0xbeef SELFDESTRUCT");
    let init_and_die = asm("PUSH 0xbeef SELFDESTRUCT");
    let a = asm(&format!(
        "PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0xbbbb GAS CALL POP
         PUSH @e - @i PUSH @i PUSH0 CODECOPY
         PUSH @e - @i PUSH0 PUSH 4 CREATE PUSH0 SSTORE
         STOP i: .bytes {} e:",
        hex::encode_prefixed(&init_and_die)
    ));
    let mut ca = Acct::contract(addr(A), a);
    ca.balance = U256::from(50);
    let mut cb = Acct::contract(addr(B), doomed);
    cb.balance = U256::from(9);
    cb.storage = vec![(U256::from(1), U256::from(1))];
    let s = Scenario { accounts: vec![rich_caller(), ca, cb], txs: vec![call(addr(SENDER), addr(A), vec![])] };
    assert_same(&s);
}

#[test]
fn transient_storage_resets_between_transactions() {
    let code = asm("PUSH0 TLOAD PUSH0 SSTORE PUSH 7 PUSH0 TSTORE PUSH0 TLOAD PUSH 1 SSTORE");
    let mut s = single(code, vec![]);
    s.txs.push(s.txs[0].clone());
    assert_same(&s);
}

#[test]
fn precompiles_one_to_four() {
    let a = asm("PUSH 0x456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3 PUSH0 MSTORE
         PUSH 28 PUSH 32 MSTORE
         PUSH 0x9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608 PUSH 64 MSTORE
         PUSH 0x4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada PUSH 96 MSTORE
         PUSH 32 PUSH 128 PUSH 128 PUSH0 PUSH 1 GAS STATICCALL POP
         PUSH 32 PUSH 160 PUSH 128 PUSH0 PUSH 2 GAS STATICCALL POP
         PUSH 32 PUSH 192 PUSH 100 PUSH 3 PUSH 3 GAS STATICCALL POP
         PUSH 64 PUSH 224 PUSH 64 PUSH0 PUSH 4 GAS STATICCALL POP
         PUSH 32 PUSH 288 PUSH 128 PUSH0 PUSH 1 PUSH 2999 STATICCALL POP
         PUSH 288 PUSH 128 RETURN");
    assert_same(&single(a, vec![]));
}

fn word(dec: &str) -> Vec<u8> {
    U256::from_str_radix(dec, 10).unwrap().to_be_bytes::<32>().to_vec()
}

/// Calls each `(precompile, input, gas)` with STATICCALL and stores the success flag and a
/// hash of the output, so gas, results and failures are all compared with revm.
fn precompile_probe(cases: &[(u64, Vec<u8>, u64)]) -> Vec<u8> {
    let mut src = String::new();
    for (i, (address, input, gas)) in cases.iter().enumerate() {
        let len = input.len();
        src.push_str(&format!(
            "PUSH {len} PUSH @d{i} PUSH0 CODECOPY
             PUSH0 PUSH0 PUSH {len} PUSH0 PUSH {address} PUSH {gas} STATICCALL PUSH {} SSTORE
             RETURNDATASIZE PUSH0 PUSH0 RETURNDATACOPY RETURNDATASIZE PUSH0 KECCAK256 PUSH {} SSTORE\n",
            2 * i,
            2 * i + 1
        ));
    }
    src.push_str("STOP\n");
    for (i, (_, input, _)) in cases.iter().enumerate() {
        src.push_str(&format!("d{i}: .bytes {}\n", hex::encode_prefixed(input)));
    }
    asm(&src)
}

#[test]
fn every_implemented_precompile_matches_revm() {
    let g1 = [word("1"), word("2")].concat();
    let g2 = [
        word("11559732032986387107991004021392285783925812861821192530917403151452391805634"),
        word("10857046999023057135944570762232829481370756359578518086990519993285655852781"),
        word("4082367875863433681332203403145435568316851327593401208105741076214120093531"),
        word("8495653923123431417604973247489272438418190587263600148770280649306958101930"),
    ]
    .concat();
    let p = "21888242871839275222246405745257275088696311157297823662689037894645226208583";
    let r = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    let neg_g1 =
        [word("1"), (U256::from_str_radix(p, 10).unwrap() - U256::from(2)).to_be_bytes::<32>().to_vec()].concat();
    let r_plus_5 = (U256::from_str_radix(r, 10).unwrap() + U256::from(5)).to_be_bytes::<32>().to_vec();
    let lens = |b: u64, e: u64, m: u64| [b, e, m].map(|v| U256::from(v).to_be_bytes::<32>().to_vec()).concat();
    let eip198 = hex::decode(concat!(
        "03fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    ))
    .unwrap();
    let mut blake = Vec::new();
    blake.extend(12u32.to_be_bytes());
    blake.extend((0..64u8).map(|b| b.wrapping_mul(37)));
    blake.extend((0..128u8).map(|b| b.wrapping_mul(11)));
    blake.extend([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let with_rounds = |rounds: u32, flag: u8| {
        let mut v = blake.clone();
        v[..4].copy_from_slice(&rounds.to_be_bytes());
        v[212] = flag;
        v
    };

    let cases: Vec<(u64, Vec<u8>, u64)> = vec![
        // modexp
        (5, [lens(1, 32, 32), eip198.clone()].concat(), 100_000),
        (5, [lens(1, 32, 32), eip198.clone()].concat(), 1_359),
        (5, [lens(64, 40, 64), (0..168u8).map(|b| b ^ 0x5a).collect()].concat(), 1_000_000),
        (5, [lens(2, 1, 2), vec![7, 9, 3, 0, 0]].concat(), 10_000),
        (5, lens(0, 64, 0), 10_000),
        (5, [lens(4, 4, 4), vec![1, 2, 3]].concat(), 10_000),
        (5, vec![0xff; 40], 10_000),
        // bn254 add / mul / pairing
        (6, [g1.clone(), g1.clone()].concat(), 1_000),
        (6, [g1.clone(), vec![0; 64]].concat(), 1_000),
        (6, [word("1"), word("3")].concat(), 1_000),
        (6, vec![], 1_000),
        (6, [g1.clone(), g1.clone()].concat(), 149),
        (7, [g1.clone(), word("2")].concat(), 10_000),
        (7, [g1.clone(), r_plus_5].concat(), 10_000),
        (7, [g1.clone(), word("0")].concat(), 10_000),
        (7, [word("1"), word("3"), word("2")].concat(), 10_000),
        (8, [g1.clone(), g2.clone(), neg_g1, g2.clone()].concat(), 200_000),
        (8, [g1.clone(), g2.clone()].concat(), 200_000),
        (8, vec![], 100_000),
        (8, [vec![0; 64], g2.clone()].concat(), 200_000),
        (8, vec![0; 191], 200_000),
        (8, [g1.clone(), g2.clone()].concat(), 78_999),
        // blake2f
        (9, with_rounds(12, 1), 1_000),
        (9, with_rounds(0, 0), 1_000),
        (9, with_rounds(1_000, 0), 10_000),
        (9, with_rounds(12, 2), 1_000),
        (9, with_rounds(12, 1)[..212].to_vec(), 1_000),
        (9, with_rounds(500, 1), 499),
    ];
    let mut s = single(precompile_probe(&cases), vec![]);
    s.txs[0].gas_limit = 10_000_000;
    assert_same(&s);

    // Both EVMs agree; also check they agree on the right answers, not on failing everything.
    let (outcomes, state) = common::run_evmscope(&s);
    assert_eq!(outcomes[0].status, "success");
    let storage = &state[&addr(A).to_string()].storage;
    let succeeded: Vec<u8> =
        (0..cases.len()).map(|i| u8::from(storage.get(&format!("{:#x}", 2 * i)).is_some_and(|v| v == "0x1"))).collect();
    let expected = [1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0];
    assert_eq!(succeeded, expected);
}

#[test]
fn out_of_gas_children_and_the_63_64_rule() {
    let spinner = asm("loop: JUMPDEST PUSH @loop JUMP");
    let a = asm("PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0xbbbb GAS CALL PUSH0 SSTORE
         GAS PUSH 1 SSTORE
         PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0xbbbb PUSH 5000 CALL PUSH 2 SSTORE");
    let s = Scenario {
        accounts: vec![rich_caller(), Acct::contract(addr(A), a), Acct::contract(addr(B), spinner)],
        txs: vec![call(addr(SENDER), addr(A), vec![])],
    };
    assert_same(&s);
}

#[test]
fn deep_recursion_is_gas_limited() {
    let r = asm("PUSH0 SLOAD PUSH 1 ADD PUSH0 SSTORE PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 ADDRESS GAS CALL POP");
    let mut s = single(r, vec![]);
    s.txs[0].gas_limit = 30_000_000;
    assert_same(&s);
}

#[test]
fn access_lists_and_fees() {
    let a = asm("PUSH0 SLOAD PUSH 1 SLOAD ADD PUSH 0xbbbb BALANCE ADD PUSH 2 SSTORE");
    let mut s = single(a, vec![]);
    s.txs[0].gas_price = U256::from(10);
    s.txs[0].access_list = vec![(addr(A), vec![U256::ZERO]), (addr(B), vec![])];
    s.txs.push(Transaction { gas_price: U256::from(3), ..call(addr(SENDER), addr(A), vec![]) });
    assert_same(&s);
}

#[test]
fn invalid_transactions_are_rejected_by_both() {
    let mut s = single(vec![STOP], vec![]);
    s.txs.push(Transaction { gas_limit: 21_000 - 1, ..call(addr(SENDER), addr(A), vec![]) });
    s.txs.push(Transaction { value: U256::MAX, ..call(addr(SENDER), addr(A), vec![]) });
    assert_same(&s);
}

// ---------------------------------------------------------------------------------------
// Property-based fuzzing with random contracts.
// ---------------------------------------------------------------------------------------

fn cat(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    parts.into_iter().flatten().collect()
}

fn pu(n: u64) -> Vec<u8> {
    push(U256::from(n))
}

fn value() -> impl Strategy<Value = U256> {
    prop_oneof![
        4 => (0u64..40).prop_map(U256::from),
        2 => any::<u64>().prop_map(U256::from),
        2 => any::<[u8; 32]>().prop_map(U256::from_be_bytes),
        1 => (1usize..=32, any::<[u8; 32]>()).prop_map(|(n, b)| U256::from_be_slice(&b[..n])),
        2 => prop::sample::select(interesting_values()),
    ]
}

fn address() -> impl Strategy<Value = U256> {
    prop::sample::select(vec![A, B, C, SENDER, 0xc014ba5e, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xdead, 0])
        .prop_map(|a| addr(a).to_word())
}

/// Init code (stored to memory offset 0 by the `store initcode` snippet).
fn known_init() -> Vec<u8> {
    deployer(&asm("PUSH 1 PUSH0 SSTORE CALLER PUSH0 MSTORE PUSH 32 PUSH0 RETURN"))
}

fn snippet() -> impl Strategy<Value = Vec<u8>> {
    let binary = prop::sample::select(vec![
        ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, EXP, SIGNEXTEND, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR,
    ]);
    let env = prop::sample::select(vec![
        ADDRESS,
        ORIGIN,
        CALLER,
        CALLVALUE,
        CALLDATASIZE,
        CODESIZE,
        GASPRICE,
        RETURNDATASIZE,
        COINBASE,
        TIMESTAMP,
        NUMBER,
        PREVRANDAO,
        GASLIMIT,
        CHAINID,
        SELFBALANCE,
        BASEFEE,
        BLOBBASEFEE,
        PC,
        MSIZE,
        GAS,
        PUSH0,
    ]);
    let calls = prop::sample::select(vec![CALL, CALLCODE, DELEGATECALL, STATICCALL]);
    prop_oneof![
        6 => (value(), value(), binary).prop_map(|(a, b, op)| cat([push(b), push(a), vec![op]])),
        1 => (value(), value(), value(), prop::sample::select(vec![ADDMOD, MULMOD]))
            .prop_map(|(a, b, n, op)| cat([push(n), push(b), push(a), vec![op]])),
        2 => (value(), prop::sample::select(vec![ISZERO, NOT, CALLDATALOAD, BLOBHASH, TLOAD]))
            .prop_map(|(a, op)| cat([push(a), vec![op]])),
        1 => (19_999_700u64..20_000_100).prop_map(|n| cat([pu(n), vec![BLOCKHASH]])),
        2 => (address(), prop::sample::select(vec![BALANCE, EXTCODESIZE, EXTCODEHASH]))
            .prop_map(|(a, op)| cat([push(a), vec![op]])),
        3 => env.prop_map(|op| vec![op]),
        1 => prop::sample::select(vec![POP, DUP1, DUP1 + 1, DUP1 + 3, SWAP1, SWAP1 + 1, SWAP1 + 2]).prop_map(|op| vec![op]),
        3 => (value(), 0u64..160, prop::sample::select(vec![MSTORE, MSTORE8]))
            .prop_map(|(v, off, op)| cat([push(v), pu(off), vec![op]])),
        1 => (0u64..160).prop_map(|off| cat([pu(off), vec![MLOAD]])),
        3 => (prop_oneof![Just(U256::ZERO), Just(U256::from(1)), Just(U256::from(2)), value()], 0u64..5)
            .prop_map(|(v, slot)| cat([push(v), pu(slot), vec![SSTORE]])),
        2 => (0u64..5).prop_map(|slot| cat([pu(slot), vec![SLOAD]])),
        1 => (value(), 0u64..3).prop_map(|(v, slot)| cat([push(v), pu(slot), vec![TSTORE]])),
        2 => (0u64..96, 0u64..96).prop_map(|(off, len)| cat([pu(len), pu(off), vec![KECCAK256]])),
        2 => (0u64..96, 0u64..64, 0u64..64, prop::sample::select(vec![CALLDATACOPY, CODECOPY, RETURNDATACOPY, MCOPY]))
            .prop_map(|(dest, off, len, op)| cat([pu(len), pu(off), pu(dest), vec![op]])),
        1 => (address(), 0u64..96, 0u64..64, 0u64..64)
            .prop_map(|(a, dest, off, len)| cat([pu(len), pu(off), pu(dest), push(a), vec![EXTCODECOPY]])),
        2 => (0u8..=4, prop::collection::vec(value(), 4), 0u64..64, 0u64..64).prop_map(|(n, topics, off, len)| {
            let mut out: Vec<u8> = topics[..n as usize].iter().flat_map(|t| push(*t)).collect();
            out.extend(cat([pu(len), pu(off), vec![LOG0 + n]]));
            out
        }),
        4 => (
            calls,
            address(),
            0u64..4,
            prop_oneof![Just(vec![GAS]), (0u64..60_000).prop_map(pu), Just(push(U256::MAX))],
            (0u64..64, 0u64..64, 0u64..64, 0u64..64),
        )
            .prop_map(|(op, a, v, gas, (ao, al, ro, rl))| {
                let value = if op == CALL || op == CALLCODE { pu(v) } else { vec![] };
                cat([pu(rl), pu(ro), pu(al), pu(ao), value, push(a), gas, vec![op]])
            }),
        1 => Just(()).prop_map(|_| {
            let init = known_init();
            let mut out = Vec::new();
            for (i, chunk) in init.chunks(32).enumerate() {
                let mut word = [0u8; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                out.push(PUSH32);
                out.extend_from_slice(&word);
                out.extend(pu(i as u64 * 32));
                out.push(MSTORE);
            }
            out
        }),
        2 => (0u64..3, prop_oneof![Just(0u64), 0u64..48], prop_oneof![Just(known_init().len() as u64), 0u64..64], prop::option::of(value()))
            .prop_map(|(v, off, len, salt)| match salt {
                Some(s) => cat([push(s), pu(len), pu(off), pu(v), vec![CREATE2]]),
                None => cat([pu(len), pu(off), pu(v), vec![CREATE]]),
            }),
        1 => (0u64..120, value(), any::<bool>())
            .prop_map(|(dest, cond, jumpi)| if jumpi { cat([push(cond), pu(dest), vec![JUMPI]]) } else { cat([pu(dest), vec![JUMP]]) }),
        2 => Just(vec![JUMPDEST]),
        1 => terminator(),
        1 => any::<u8>().prop_map(|b| vec![b]),
    ]
}

fn terminator() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(vec![STOP]),
        (0u64..96, 0u64..64).prop_map(|(off, len)| cat([pu(len), pu(off), vec![RETURN]])),
        (0u64..96, 0u64..64).prop_map(|(off, len)| cat([pu(len), pu(off), vec![REVERT]])),
        Just(vec![INVALID]),
        address().prop_map(|a| cat([push(a), vec![SELFDESTRUCT]])),
    ]
}

fn program() -> impl Strategy<Value = Vec<u8>> {
    (prop::collection::vec(snippet(), 1..24), terminator()).prop_map(|(parts, end)| cat(parts.into_iter().chain([end])))
}

fn contract(at: u64) -> impl Strategy<Value = Acct> {
    (program(), 0u64..1000, prop::collection::vec((0u64..5, prop_oneof![Just(0u64), Just(1u64), 2u64..9]), 0..4))
        .prop_map(move |(code, balance, slots)| Acct {
            address: addr(at),
            balance: U256::from(balance),
            nonce: 1,
            code,
            storage: slots.into_iter().map(|(k, v)| (U256::from(k), U256::from(v))).collect(),
        })
}

fn transaction() -> impl Strategy<Value = Transaction> {
    (
        prop_oneof![6 => Just(Some(A)), 2 => Just(Some(B)), 1 => Just(Some(0xdead)), 1 => Just(None)],
        0u64..50,
        prop::collection::vec(any::<u8>(), 0..40),
        prop_oneof![Just(100_000u64), Just(1_000_000u64), 60_000u64..3_000_000],
        program(),
    )
        .prop_map(|(to, value, data, gas_limit, init)| Transaction {
            caller: addr(SENDER),
            to: to.map(addr),
            value: U256::from(value),
            data: if to.is_some() { data } else { init },
            gas_limit,
            ..Default::default()
        })
}

fn scenario() -> impl Strategy<Value = Scenario> {
    (contract(A), contract(B), contract(C), prop::collection::vec(transaction(), 1..=3))
        .prop_map(|(a, b, c, txs)| Scenario { accounts: vec![rich_caller(), a, b, c], txs })
}

fn fuzz_cases() -> u32 {
    std::env::var("EVMSCOPE_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(300)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: fuzz_cases(), max_shrink_iters: 4000, ..ProptestConfig::default() })]

    #[test]
    fn random_contracts_match_revm(s in scenario()) {
        assert_same(&s);
    }
}

/// Prints what the fuzzer actually exercises. Run with:
/// `cargo test --release --test differential coverage -- --ignored --nocapture`
#[test]
#[ignore]
fn coverage_report() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Counter {
        ops: BTreeMap<u8, u64>,
        frames: u64,
        max_depth: usize,
    }
    impl evmscope::Tracer for Counter {
        fn step(&mut self, interp: &evmscope::Interpreter, _: &evmscope::State) {
            *self.ops.entry(interp.current_op()).or_default() += 1;
            self.max_depth = self.max_depth.max(interp.ctx.depth);
        }
        fn frame_start(&mut self, _: &evmscope::FrameStart<'_>) {
            self.frames += 1;
        }
    }

    let mut runner = TestRunner::deterministic();
    let mut counter = Counter::default();
    let mut statuses: BTreeMap<String, u64> = BTreeMap::new();
    let cases = 5_000;
    for _ in 0..cases {
        let s = scenario().new_tree(&mut runner).unwrap().current();
        let mut state = evmscope::State::new();
        for a in &s.accounts {
            state.deploy(a.address, a.code.clone());
            state.fund(a.address, a.balance);
        }
        let mut evm = evmscope::Evm::new(state, common::block());
        for tx in &s.txs {
            let key = match evm.transact_with(tx, &mut counter) {
                Ok(r) => format!("{:?}", r.status).split('(').next().unwrap().to_string(),
                Err(_) => "Invalid".into(),
            };
            *statuses.entry(key).or_default() += 1;
        }
    }
    let total: u64 = counter.ops.values().sum();
    println!("{cases} scenarios, {total} instructions, {} frames, max depth {}", counter.frames, counter.max_depth);
    println!("tx outcomes: {statuses:?}");
    println!(
        "distinct opcodes executed: {} of 149",
        counter.ops.keys().filter(|op| evmscope::opcode::info(**op).is_some()).count()
    );
    let missing: Vec<String> = (0..=255u8)
        .filter(|op| evmscope::opcode::info(*op).is_some() && !counter.ops.contains_key(op))
        .map(evmscope::opcode::name)
        .collect();
    println!("never executed: {missing:?}");
}
