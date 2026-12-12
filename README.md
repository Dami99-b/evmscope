# evmscope

[![CI](https://github.com/Dami99-b/evmscope/actions/workflows/ci.yml/badge.svg)](https://github.com/Dami99-b/evmscope/actions/workflows/ci.yml)

An Ethereum Virtual Machine written from scratch in Rust, with a time-travel debugger that runs in your browser.

**Live debugger: https://dami99-b.github.io/evmscope/**

![The evmscope debugger stepping through a reentrancy attack on a vault contract](docs/screenshot.png)

evmscope implements the EVM as of the Cancun upgrade. It covers all 149 opcodes, gas metering, calls, contract creation and a world state that can roll back any call. Its results are checked against [revm](https://github.com/bluealloy/revm), the EVM used by Reth and Foundry. Gas used, return data, logs, refunds and every account's final state must match exactly.

The same Rust code compiles to WebAssembly and powers the debugger. You can write assembly or run real Solidity contracts (including OpenZeppelin's ERC-20), then step forwards and backwards through every instruction. At each step the debugger shows the stack, memory and storage, plus a plain-English line saying what the instruction is doing.

## Features

**The EVM** (`crates/evmscope`)
- **Instruction set:** all Cancun opcodes, including `PUSH0`, transient storage (`TLOAD`/`TSTORE`), `MCOPY`, `BLOBHASH` and `BLOBBASEFEE`.
- **Gas:**
  - EIP-2929 cold and warm access
  - EIP-2200 and EIP-3529 `SSTORE` costs and refunds
  - memory expansion
  - the EIP-150 rule that forwards all but 1/64 of the gas
  - the 2300-gas stipend for value transfers
  - EIP-3860 limits on init code
- **Calls and creation:** `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE` and `CREATE2`, with address collisions, the depth limit, code-size and `0xEF` rules (EIP-170, EIP-3541) and EIP-6780 `SELFDESTRUCT`.
- **No recursion:** call frames live on an explicit stack instead of the native call stack. Deep call chains are safe under WebAssembly, and a debugger sees every frame in order.
- **Journaled state:** every change records how to undo itself, so a reverted call rolls back in time proportional to what it changed.
- **Transactions:** intrinsic gas, EIP-2930 access lists, fees paid to the block producer (coinbase), and the refund cap.
- **Precompiles:** nine of Cancun's ten. These are `ecrecover`, `sha256`, `ripemd160` and `identity`, plus:
  - `modexp`, with EIP-2565 pricing
  - the alt_bn128 add, multiply and pairing check (EIP-196 and EIP-197), using arkworks, the curve library revm uses
  - `blake2f` (EIP-152), written from scratch
- **Tracing:** a `Tracer` trait, an [EIP-3155](https://eips.ethereum.org/EIPS/eip-3155) JSON tracer that can be compared line by line with geth or revm, and a `Recorder` that captures a whole run for replay.
- **Assembler and disassembler:** labels, label arithmetic, `selector("transfer(address,uint256)")` and `keccak("...")`.

**The debugger** (`crates/evmscope-wasm`, `web/`)
- **Gas trace:** drawn like an oscilloscope screen, with the call depth underneath and markers for storage writes, events, calls and reverts. Click or drag to jump anywhere; zoom into long runs.
- **Stepping:** step into, over or out of calls, or jump to the next storage write or call.
- **Code view:** the code being executed, with the current instruction highlighted and code that never ran dimmed.
- **Panels:** decoded events and revert reasons (`Error(string)`, `Panic`, custom errors), the full call tree, and storage as it stood at that moment, including rolled-back writes.
- **Examples:** three hand-written assembly programs and five Solidity scenarios, including a BN254 pairing check of the kind zk-proof verifiers run.

**The CLI** (`crates/evmscope-cli`)

```console
$ cargo run -p evmscope-cli -- run --asm examples/sum.easm
status    return
gas used  21588 (refunded 0)
output    0x0000000000000000000000000000000000000000000000000000000000000037

$ cargo run -p evmscope-cli -- run 0x6001600201 --trace     # EIP-3155 JSON, one line per instruction
$ cargo run -p evmscope-cli -- disasm 0x60026003015f5260205ff3
```

## How it is tested

Every test below compares evmscope with revm on gas used, refund, output, logs and the final state of every account. Any difference fails the test.

| Suite | What it covers |
|---|---|
| **Unit tests** (32) | Opcode table, signed arithmetic, EIP-55 checksums, journal rollback, `CREATE`/`CREATE2` addresses against published vectors, precompile vectors (go-ethereum's `ecrecover` case, the EIP-198 `modexp` example, BLAKE2b-512 of "abc", BN254 doubling and pairing identities), the assembler, the recorder |
| **Hand-written scenarios** (14) | Every arithmetic op on boundary values; the `SSTORE` gas table from EIP-2200 with original values 0, 1 and 2; nested calls of every kind; reverts inside reverts; `CREATE2` collisions; EIP-6780; transient storage across transactions; the 63/64 rule; recursion until gas runs out; access lists and fees; 28 precompile calls covering valid inputs, off-curve points, bad lengths and exact out-of-gas boundaries |
| **Solidity contracts** (5) | OpenZeppelin ERC-20 (transfers, allowances, custom errors); a vault with a transient-storage reentrancy lock under attack; a `CREATE2` factory with `try`/`catch`; insertion sort and checked-overflow panics; a BN254 pairing check, `modexp` and BLAKE2 called from Solidity. Compiled with solc 0.8.28 for Cancun (`contracts/`) |
| **Property-based fuzzing** | Random multi-contract programs and multi-transaction scenarios generated with `proptest`, run on both EVMs. 300 cases on every `cargo test`, 5,000 in CI. A 20,000-case run passed. A coverage run of 5,000 scenarios executed a million instructions across 69,000 call frames, reached call depth 374 and used all 149 opcodes |
| **Debugger and CLI** (8) | Step descriptions, gas accounting across frames, rolled-back storage in the view, `$N` contract references; CLI output, EIP-3155 traces and exit codes |

```console
$ cargo test --workspace                                            # everything
$ EVMSCOPE_FUZZ_CASES=20000 cargo test --release --test differential random
$ cargo test --release --test differential coverage -- --ignored --nocapture
```

## Performance

`cargo run --release -p evmscope --example bench` runs the same programs on both EVMs and checks that they agree on gas:

| Workload | Gas | evmscope | revm |
|---|---|---|---|
| Arithmetic loop | 7.8 M | 486 Mgas/s | 1,016 Mgas/s |
| Keccak and memory loop | 1.9 M | 152 Mgas/s | 181 Mgas/s |

Measured on a 2-core cloud VM. evmscope runs a plain `match` per instruction and calls the tracer on every step, so it is about half the speed of revm on pure arithmetic. When hashing dominates, the gap shrinks to about 20%.

## Use it as a library

```rust
use evmscope::{Address, Evm, Transaction, U256, asm};

let code = asm::assemble("PUSH 2 PUSH 3 ADD PUSH0 MSTORE PUSH 32 PUSH0 RETURN")?;
let contract = Address::from_low_u64(0xc0de);

let mut evm = Evm::default();
evm.state.deploy(contract, code);
let result = evm.transact(&Transaction { to: Some(contract), ..Default::default() })?;

assert_eq!(U256::from_be_slice(&result.output), U256::from(5));
```

## Repository layout

```
crates/evmscope/        the EVM: interpreter, frames, state, gas, precompiles, tracer, recorder, assembler
crates/evmscope-cli/    command-line runner, EIP-3155 tracer, assembler and disassembler
crates/evmscope-wasm/   WebAssembly bindings and the step-inspection API behind the debugger
web/                    the debugger (HTML, CSS and vanilla JavaScript, no build step)
contracts/              Solidity used in tests and examples; scripts/ compiles them
examples/               assembly programs
docs/ARCHITECTURE.md    how the pieces fit together
```

## Run the debugger locally

```console
$ rustup target add wasm32-unknown-unknown
$ cargo install wasm-bindgen-cli --version 0.2.130
$ ./scripts/build-web.sh
$ python3 -m http.server -d web 8000      # then open http://localhost:8000
```

Pushing to `main` builds the debugger and deploys it to GitHub Pages (`.github/workflows/pages.yml`).

## Limitations

- **Precompiles:** KZG point evaluation (`0x0a`, used by blob rollups) is not implemented. A call to it halts with an error that names it, so it never fails silently.
- **Hard fork:** the rules are Cancun's. Prague and Osaka changes (EIP-7702 delegation, the EIP-7623 calldata floor, `CLZ`) are not included.
- **Blocks:** there is no blob fee market. `BLOCKHASH` returns deterministic stand-in hashes, because there is no real chain behind the in-memory state.
- **State:** evmscope does not fork state from a live network.

## License

MIT
