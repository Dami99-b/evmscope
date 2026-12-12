//! Real compiler output: contracts from `contracts/` (compiled by solc 0.8.28 for Cancun,
//! including OpenZeppelin's ERC-20) run on evmscope and revm with identical results.

mod common;

use common::{Acct, Scenario, assert_same, call, create, run_evmscope};
use evmscope::{Address, Transaction, U256, create_address, create2_address, hex, keccak256};

const SENDER: u64 = 0xca11e5;
const ALICE: u64 = 0xa11ce;
const BOB: u64 = 0xb0b;

fn addr(n: u64) -> Address {
    Address::from_low_u64(n)
}

fn fixture(name: &str, field: &str) -> Vec<u8> {
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/contracts.json")).unwrap();
    let hex_str = json["contracts"][name][field].as_str().unwrap_or_else(|| panic!("no {field} for {name}"));
    hex::decode(hex_str).unwrap()
}

fn word(v: U256) -> Vec<u8> {
    v.to_be_bytes::<32>().to_vec()
}

fn num(n: u128) -> Vec<u8> {
    word(U256::from(n))
}

fn address_word(a: Address) -> Vec<u8> {
    word(a.to_word())
}

fn calldata(signature: &str, args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = keccak256(signature.as_bytes())[..4].to_vec();
    for a in args {
        out.extend_from_slice(a);
    }
    out
}

fn deploy_tx(name: &str, ctor_args: &[Vec<u8>]) -> Transaction {
    let mut init = fixture(name, "bytecode");
    for a in ctor_args {
        init.extend_from_slice(a);
    }
    create(addr(SENDER), init)
}

fn from(sender: u64, to: Address, data: Vec<u8>) -> Transaction {
    call(addr(sender), to, data)
}

fn people() -> Vec<Acct> {
    vec![Acct::eoa(addr(SENDER), 10u128.pow(24)), Acct::eoa(addr(ALICE), 0), Acct::eoa(addr(BOB), 0)]
}

const ETHER: u128 = 1_000_000_000_000_000_000;

#[test]
fn openzeppelin_erc20() {
    let token = create_address(addr(SENDER), 0);
    let supply = 1_000_000 * ETHER;
    let txs = vec![
        deploy_tx("ScopeToken", &[num(supply)]),
        from(SENDER, token, calldata("transfer(address,uint256)", &[address_word(addr(ALICE)), num(1_000)])),
        from(SENDER, token, calldata("approve(address,uint256)", &[address_word(addr(BOB)), num(500)])),
        from(ALICE, token, calldata("transfer(address,uint256)", &[address_word(addr(BOB)), num(10)])),
        // Reverts with ERC20InsufficientBalance(alice, 990, 10^30).
        from(ALICE, token, calldata("transfer(address,uint256)", &[address_word(addr(BOB)), num(10u128.pow(30))])),
        from(
            BOB,
            token,
            calldata(
                "transferFrom(address,address,uint256)",
                &[address_word(addr(SENDER)), address_word(addr(BOB)), num(300)],
            ),
        ),
        // Reverts with ERC20InsufficientAllowance.
        from(
            BOB,
            token,
            calldata(
                "transferFrom(address,address,uint256)",
                &[address_word(addr(SENDER)), address_word(addr(BOB)), num(300)],
            ),
        ),
        from(SENDER, token, calldata("balanceOf(address)", &[address_word(addr(ALICE))])),
        from(SENDER, token, calldata("name()", &[])),
        from(SENDER, token, calldata("symbol()", &[])),
        from(SENDER, token, calldata("totalSupply()", &[])),
    ];
    let s = Scenario { accounts: people(), txs };
    assert_same(&s);

    // And independently of revm, the answers are the right ones.
    let (outcomes, _) = run_evmscope(&s);
    let status: Vec<&str> = outcomes.iter().map(|o| o.status).collect();
    assert_eq!(
        status,
        [
            "success", "success", "success", "success", "revert", "success", "revert", "success", "success", "success",
            "success"
        ]
    );
    assert_eq!(outcomes[7].output, hex::encode_prefixed(&num(990)));
    assert!(outcomes[4].output.starts_with("0xe450d38c"), "ERC20InsufficientBalance selector");
    assert_eq!(outcomes[1].logs.len(), 1, "Transfer event");
}

#[test]
fn vault_with_transient_reentrancy_lock() {
    let vault = create_address(addr(SENDER), 0);
    let attacker = create_address(addr(SENDER), 1);
    let txs = vec![
        deploy_tx("Vault", &[]),
        deploy_tx("Attacker", &[address_word(vault)]),
        Transaction { value: U256::from(5 * ETHER), ..from(SENDER, vault, calldata("deposit()", &[])) },
        from(SENDER, vault, calldata("withdraw(uint256)", &[num(2 * ETHER)])),
        from(SENDER, vault, calldata("withdraw(uint256)", &[num(100 * ETHER)])),
        Transaction { value: U256::from(ETHER), ..from(SENDER, attacker, calldata("attack()", &[])) },
        from(SENDER, attacker, calldata("reentered()", &[])),
    ];
    let s = Scenario { accounts: people(), txs };
    assert_same(&s);
    let (outcomes, _) = run_evmscope(&s);
    assert_eq!(outcomes[4].status, "revert");
    assert_eq!(outcomes[5].status, "success");
    assert_eq!(outcomes[6].output, hex::encode_prefixed(&num(1)), "receive() ran once; the re-entry was blocked");
}

#[test]
fn factory_create2_and_try_catch() {
    let factory = create_address(addr(SENDER), 0);
    let salt = word(U256::from(0x5a17));
    let mut child_init = fixture("Child", "bytecode");
    child_init.extend(num(7));
    let child = create2_address(factory, U256::from(0x5a17), keccak256(&child_init));
    let txs = vec![
        deploy_tx("Factory", &[]),
        from(SENDER, factory, calldata("predict(uint256,bytes32)", &[num(7), salt.clone()])),
        from(SENDER, factory, calldata("deploy(uint256,bytes32)", &[num(7), salt.clone()])),
        from(SENDER, factory, calldata("tryDeploy(uint256,bytes32)", &[num(7), salt.clone()])),
        from(SENDER, factory, calldata("tryDeploy(uint256,bytes32)", &[num(8), salt])),
        from(SENDER, child, calldata("ping()", &[])),
        from(SENDER, child, calldata("id()", &[])),
    ];
    let s = Scenario { accounts: people(), txs };
    assert_same(&s);
    let (outcomes, _) = run_evmscope(&s);
    assert_eq!(outcomes[1].output, hex::encode_prefixed(&address_word(child)), "predicted address");
    assert_eq!(outcomes[2].output, hex::encode_prefixed(&address_word(child)), "deployed address");
    assert_eq!(outcomes[3].output, hex::encode_prefixed(&num(0)), "same salt and args collide");
    assert_eq!(outcomes[4].output, hex::encode_prefixed(&num(1)), "different args, different address");
    assert_eq!(outcomes[6].output, hex::encode_prefixed(&num(7)));
}

#[test]
fn sorter_loops_and_memory() {
    let sorter = create_address(addr(SENDER), 0);
    let values: Vec<u128> = (0..40u128).map(|i| (i * 7919 + 13) % 101).collect();
    let mut args = vec![num(32), num(values.len() as u128)];
    args.extend(values.iter().map(|v| num(*v)));
    let txs = vec![
        deploy_tx("Sorter", &[]),
        from(SENDER, sorter, calldata("sort(uint256[])", &args)),
        from(SENDER, sorter, calldata("fib(uint256)", &[num(90)])),
        // fib(400) overflows uint256: Solidity's checked arithmetic panics (0x11).
        from(SENDER, sorter, calldata("fib(uint256)", &[num(400)])),
    ];
    let s = Scenario { accounts: people(), txs };
    assert_same(&s);
    let (outcomes, _) = run_evmscope(&s);
    let mut sorted = values.clone();
    sorted.sort();
    let mut expected = vec![num(32), num(sorted.len() as u128)];
    expected.extend(sorted.iter().map(|v| num(*v)));
    assert_eq!(outcomes[1].output, hex::encode_prefixed(&expected.concat()));
    assert_eq!(outcomes[2].output, hex::encode_prefixed(&num(2_880_067_194_370_816_120)));
    assert_eq!(outcomes[3].status, "revert");
}

#[test]
fn cryptographic_precompiles_from_solidity() {
    let demo = create_address(addr(SENDER), 0);
    let txs = vec![
        deploy_tx("PrecompileDemo", &[]),
        from(SENDER, demo, calldata("pairingCheck()", &[])),
        from(SENDER, demo, calldata("fermat()", &[])),
        from(SENDER, demo, calldata("blake2Abc()", &[])),
    ];
    let s = Scenario { accounts: people(), txs };
    assert_same(&s);
    let (outcomes, _) = run_evmscope(&s);
    assert_eq!(outcomes[1].output, hex::encode_prefixed(&num(1)), "the bn254 pairing check holds");
    assert_eq!(outcomes[2].output, hex::encode_prefixed(&num(1)), "3^(p-1) mod p = 1");
    assert_eq!(
        outcomes[3].output, "0xba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
        "BLAKE2b-512(\"abc\")"
    );
}
