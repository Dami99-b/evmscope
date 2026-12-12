# How evmscope works

This document follows one transaction through the code, then covers the recorder that powers the debugger and the way everything is tested.

```
Transaction ──► Evm::transact_with ──► frame loop ──► Interpreter::step  (one instruction)
                     │                    │                 │
                     │                    │                 └──► Host: State + BlockEnv + Transaction
                     │                    ├──► start_call / start_create   (new frame or instant result)
                     │                    └──► finish_frame + land          (commit or roll back, resume parent)
                     └──► refunds, fees, end_tx (EIP-161 cleanup, transient storage cleared)

Tracer hooks: frame_start, step, step_end, frame_end  ──►  Eip3155Tracer | Recorder | your own
```

## 1. One instruction: `interpreter.rs`

`Interpreter` is the state of one call frame: the code (with its jump destinations found up front), the program counter, the stack, memory, the gas meter, the return-data buffer and the `CallContext` (address, caller, value, calldata, static flag, depth).

`step()` runs exactly one instruction:

1. Read the opcode. Running past the end of the code reads as `STOP`.
2. Look it up in the opcode table (`opcode.rs`), which records each opcode's immediate size, stack inputs and outputs, and fixed gas.
3. Check stack underflow and overflow once, for the whole instruction. After this check, individual pops cannot fail.
4. Charge the fixed gas, then run the instruction. A single `match` charges the variable costs (memory growth, cold access, copies, `EXP` bytes, `SSTORE` rules).
5. Return a `Control` value:
   - `Continue`
   - `Exit(status, output)`
   - `Call(request)` or `Create(request)` when a sub-call is needed

Any error (`Halt`) sets the frame's gas to zero, which is the EVM rule: exceptional halts consume all remaining gas.

The interpreter never calls into a child frame itself. That is the key design choice of the project, explained next.

## 2. Frames without recursion: `evm.rs`

Most interpreters handle `CALL` by recursively calling `execute()`. evmscope keeps frames in a `Vec<Frame>` instead:

```
loop {
    run the top frame until it returns a Control
    Call/Create  → start_call/start_create: either push a new frame, or produce a result
                   at once (precompile, account without code, depth limit, insufficient
                   balance, address collision) and hand it straight back to the caller
    Exit         → pop the frame, finish_frame (code deposit for creates, commit or roll back),
                   then land() the result in the parent: unused gas, return data, memory copy,
                   success flag or new address on the stack
}
```

This has three benefits:
- **No native stack overflow.** A call chain 1024 frames deep cannot exhaust the native stack, which matters most in WebAssembly, where the stack is small.
- **Debugging.** A tracer sees frames start and end in order, which is what the time-travel debugger needs.
- **Testing.** The rules for entering and leaving frames live in one place, so they are easy to test.

`message_for` turns a request into the child's context. That is where the four call kinds differ:

| | storage / `ADDRESS` | `CALLER` | `CALLVALUE` | wei moves | static |
|---|---|---|---|---|---|
| `CALL` | target | current contract | value | current → target | inherited |
| `CALLCODE` | current contract | current contract | value | current → current (balance checked) | inherited |
| `DELEGATECALL` | current contract | current caller | current value | none | inherited |
| `STATICCALL` | target | current contract | 0 | none | yes |

## 3. Gas, exactly

Gas is the part that is easy to get almost right. The tests demand exact agreement with revm, so these rules are implemented in full:

- **Memory:** `3·words + words²/512`, charged on growth only.
  - Offsets are validated before any allocation, so a huge offset becomes an out-of-gas error rather than a 4 GB allocation.
- **EIP-2929:** the first touch of an account costs 2600 and of a storage slot 2100; later touches cost 100. The sets of warm accounts and slots are journaled, so a reverted call also "un-warms" what it touched.
- **`SSTORE`:** follows EIP-2200 as amended by EIP-2929 and EIP-3529.
  - It needs the slot's *original* value (as at the start of the transaction), its *current* value and the *new* value.
  - `State` records the original value the first time a slot is written in a transaction.
  - The 2300-gas sentry stops `SSTORE` from running on a call stipend.
- **Calls:** the cost is charged in this order:
  1. memory growth
  2. warm or cold access
  3. the value-transfer fee and the new-account fee
  4. then all but 1/64 of what remains is forwarded
  
  A value transfer adds the 2300 stipend on top, paid by the protocol. If the call fails before running (depth or balance), all of that gas comes back.
- **Creates:**
  - 32,000 base, plus 2 gas per word of init code (EIP-3860), plus 6 per word for hashing under `CREATE2`.
  - Deployed code costs 200 per byte.
  - Code larger than 24,576 bytes or starting with `0xEF` fails, consuming all gas.
- **Refunds:** these accumulate in the journaled state and are capped at one fifth of gas used.

## 4. State that can be rolled back: `state.rs`

`State` holds the accounts (balance, nonce, code, storage) in `BTreeMap`s, so iteration order and output are deterministic. Every mutation during a transaction pushes an undo entry onto a journal:

```rust
enum Entry { NewAccount(..), Balance(addr, previous), Nonce(..), Code(..), Storage(addr, key, previous),
             Transient(..), WarmAccount(..), WarmSlot(..), Refund(previous), Log, Created(..), Destroyed(..) }
```

- **Checkpoints:** a frame takes a `Checkpoint`, which is just the journal's length.
- **Rolling back:** reverting pops entries back to that length, undoing each one. Entries are pushed in an order that makes undo safe: an account's `NewAccount` entry always comes before any change to that account.
- **Committing:** this costs nothing. The entries stay, because an outer frame may still revert.

At the end of a transaction, `end_tx` does the cleanup:
- deletes accounts that self-destructed (only those created in the same transaction, per EIP-6780)
- removes accounts left empty (EIP-161)
- clears transient storage

## Precompiles: `precompiles.rs`

Calls to `0x01`–`0x0a` never run bytecode. `start_call` sees the address and runs Rust directly:
- **`blake2f`** is written from scratch: the BLAKE2b compression function with a caller-chosen number of rounds, costing one gas per round.
- **`modexp`** prices the call by EIP-2565 before touching the numbers. The lengths in the header can claim up to 2^256 bytes, so they are checked against the gas available first: a call that could never pay fails instead of allocating. The arithmetic itself uses `num-bigint`.
- **The BN254 operations** (add, multiply, pairing check) use arkworks, the same library revm uses. They reject points that are off the curve or not in the right subgroup.
- **Any failure** (bad input, out of gas) consumes all the gas the call was given, the same as an exceptional halt in ordinary code.

## 5. Watching execution: `tracer.rs` and `debugger.rs`

`Tracer` has four hooks, all with empty defaults: `frame_start`, `step`, `step_end` and `frame_end`.
- `Eip3155Tracer` writes the standard JSON trace.
- `Recorder` captures a whole run for replay. Before every instruction it stores:
  - the stack, copied
  - memory, as an index into a list of snapshots. A new snapshot is stored only when memory actually changed, so a 10,000-step run with a few `MSTORE`s holds a few snapshots, not 10,000
  - gas, depth, refund counter and frame index
  - storage writes and emitted logs, as events with the step that caused them

When a frame reverts, the recorder marks its logs as rolled back. It also appends "restore" writes for every slot the frame touched, holding the values after the rollback. `Recording::storage_at(step)` can then rebuild the storage of any account at any step by replaying writes over the starting state, including writes that were later undone.

## 6. In the browser: `crates/evmscope-wasm` and `web/`

`Session` runs a list of transactions under the recorder and answers questions about any step. It is plain Rust and tested natively. The `wasm-bindgen` layer only converts types:
- per-step series that draw the timeline (gas, opcode, depth, pc, code) are returned as typed arrays
- step details are returned as JSON, fetched only for the step being shown

The gas line shows gas used by the whole transaction, not only the current frame. Gas held by parent frames is added back: a child frame's "frozen" amount is what its ancestors had left right after their `CALL`. With that, the line rises steadily through nested calls instead of jumping each time a call starts.

The web page is plain HTML, CSS and JavaScript with no build step. The trace is drawn once to an offscreen canvas; moving the cursor only redraws the cursor. Long runs are drawn as a min/max envelope per pixel.

## 7. Testing strategy

The central idea is **differential testing**: run the same thing on evmscope and on revm, and compare everything observable.

- `tests/common/mod.rs` turns a `Scenario` (accounts plus transactions) into both EVMs' inputs, runs them, and compares a normalized view of each outcome and of the final state.
- `tests/differential.rs` holds hand-written scenarios for each tricky rule, plus a `proptest` generator. The generator builds contracts from "snippets" that push their own operands. That keeps random programs meaningful: most instructions get valid inputs, while invalid jumps, stack underflows and odd bytes still appear often enough to test failure paths. Snippet types include:
  - arithmetic
  - memory and storage
  - logs
  - calls of every kind between three contracts and the precompiles
  - creates from a stored init code
  - jumps and terminators
- `tests/solidity.rs` runs real compiler output, including OpenZeppelin's ERC-20.

Agreement alone can hide bugs: if both EVMs halt at the same early point, they agree on nothing useful. The precompile probe therefore also asserts which of its 28 calls succeed. That assertion caught exactly this case: one failing call had been given 10 million gas, and burning it starved every call after it.

The fuzzer has already caught real problems. Early on it found that the test harness had configured revm for Prague instead of Cancun: a one-byte calldata transaction showed a 17-gas difference, which is the EIP-7623 calldata floor. A failing case shrinks to a minimal program, printed with a disassembly of every contract.

## Design decisions

| Decision | Why |
|---|---|
| `ruint` for 256-bit words | The same integer type revm and Alloy use; well tested `mulmod`, `addmod` and `pow`. The interpreter logic is the interesting part to write by hand. |
| `BTreeMap` state | Deterministic iteration for tests, traces and storage views. The cost is a log factor that does not matter at this scale. |
| `Arc<Bytecode>` with jump destinations computed up front | Code is shared between frames and the recorder. `JUMPDEST` checks are a bit lookup. |
| `&mut dyn Tracer` | One code path for tracing and plain runs. Costs a virtual call per instruction; the benchmark shows where that leaves us. |
| No `unsafe` | Bounds are checked where the EVM requires it, and the stack height is checked once per instruction. |
