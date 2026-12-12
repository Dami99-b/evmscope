//! Runs a set of transactions under the recorder and answers questions about any step.
//! Plain Rust (no wasm types), so it is tested natively.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use evmscope::debugger::{Recorder, Recording, Step};
use evmscope::interpreter::CallKind;
use evmscope::opcode::{self, *};
use evmscope::{Address, Bytecode, Evm, State, Transaction, TxResult, U256, asm, hex};
use serde::Deserialize;
use serde_json::{Value, json};

fn default_gas() -> u64 {
    1_000_000
}

fn default_max_steps() -> usize {
    50_000
}

/// An account to create before the transactions run.
#[derive(Debug, Deserialize)]
pub struct AccountSpec {
    pub address: Address,
    /// Hex bytecode.
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub balance: Option<String>,
    #[serde(default)]
    pub nonce: Option<u64>,
    #[serde(default)]
    pub storage: BTreeMap<String, String>,
}

/// A transaction to run. `to: null` deploys `data` as init code.
///
/// `to` may also be `"$N"`: the contract created by transaction `N`. Inside `data`, `{$N}`
/// is replaced by that address as a 32-byte ABI word (for constructor or call arguments).
#[derive(Debug, Deserialize)]
pub struct TxSpec {
    #[serde(default)]
    pub from: Option<Address>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default = "default_gas")]
    pub gas: u64,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    #[serde(default)]
    pub accounts: Vec<AccountSpec>,
    pub txs: Vec<TxSpec>,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
}

/// The default sender in the playground.
pub const SENDER: u64 = 0xca11e5;

fn parse_u256(s: &str) -> Result<U256, String> {
    let s = s.trim();
    let parsed = match s.strip_prefix("0x") {
        Some("") => Ok(U256::ZERO),
        Some(h) => U256::from_str_radix(h, 16),
        None if s.is_empty() => Ok(U256::ZERO),
        None => U256::from_str_radix(s, 10),
    };
    parsed.map_err(|_| format!("invalid number {s:?}"))
}

fn word_hex(v: U256) -> String {
    format!("{v:#x}")
}

struct TxRun {
    label: String,
    tx: Transaction,
    initial: State,
    result: Result<TxResult, String>,
    recording: Recording,
    /// Global index of this transaction's first step.
    offset: usize,
    /// For each frame: gas held by its ancestors while it runs (see `gas_used_series`).
    frozen: Vec<u64>,
}

/// A finished run that can be inspected step by step.
pub struct Session {
    runs: Vec<TxRun>,
    codes: Vec<Arc<Bytecode>>,
    code_index: HashMap<[u8; 32], usize>,
    total_steps: usize,
}

impl Session {
    pub fn run(req: Request) -> Result<Session, String> {
        if req.txs.is_empty() {
            return Err("add at least one transaction".into());
        }
        let mut evm = Evm::default();
        let sender = Address::from_low_u64(SENDER);
        evm.state.fund(sender, U256::from(10u128.pow(24)));
        for a in &req.accounts {
            let code = hex::decode(&a.code).map_err(|e| format!("account {}: bad code: {e}", a.address))?;
            if !code.is_empty() {
                evm.state.deploy(a.address, code);
            }
            if let Some(b) = &a.balance {
                evm.state.fund(a.address, parse_u256(b)?);
            }
            if let Some(n) = a.nonce {
                let mut acc = evm.state.account(&a.address).cloned().unwrap_or_default();
                acc.nonce = n;
                evm.state.insert_account(a.address, acc);
            }
            for (k, v) in &a.storage {
                evm.state.set_storage(a.address, parse_u256(k)?, parse_u256(v)?);
            }
        }

        let mut session = Session { runs: Vec::new(), codes: Vec::new(), code_index: HashMap::new(), total_steps: 0 };
        let mut budget = req.max_steps;
        let mut created: Vec<Option<Address>> = Vec::new();
        for (i, spec) in req.txs.iter().enumerate() {
            let created_by = |n: &str| -> Result<Address, String> {
                let n: usize = n.parse().map_err(|_| format!("transaction {}: bad reference ${n}", i + 1))?;
                created
                    .get(n)
                    .copied()
                    .flatten()
                    .ok_or(format!("transaction {}: transaction {n} created no contract", i + 1))
            };
            let to = match spec.to.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(r) if r.starts_with('$') => Some(created_by(&r[1..])?),
                Some(a) => Some(a.parse().map_err(|e| format!("transaction {}: bad address: {e}", i + 1))?),
            };
            let mut data = spec.data.clone();
            while let Some(start) = data.find("{$") {
                let end = data[start..].find('}').map(|e| start + e).ok_or("unclosed {$ in data")?;
                let word = hex::encode(&created_by(&data[start + 2..end])?.to_word().to_be_bytes::<32>());
                data.replace_range(start..=end, &word);
            }
            let tx = Transaction {
                caller: spec.from.unwrap_or(sender),
                to,
                value: parse_u256(spec.value.as_deref().unwrap_or("0"))?,
                data: hex::decode(&data).map_err(|e| format!("transaction {}: bad data: {e}", i + 1))?,
                gas_limit: spec.gas,
                ..Default::default()
            };
            let initial = evm.state.clone();
            let mut recorder = Recorder::new(budget);
            let result = evm.transact_with(&tx, &mut recorder).map_err(|e| e.to_string());
            created.push(result.as_ref().ok().and_then(|r| r.created));
            let recording = recorder.finish();
            budget = budget.saturating_sub(recording.steps.len());
            for f in &recording.frames {
                if !session.code_index.contains_key(&f.code.hash()) {
                    session.code_index.insert(f.code.hash(), session.codes.len());
                    session.codes.push(f.code.clone());
                }
            }
            let frozen = frozen_gas(&recording);
            let offset = session.total_steps;
            session.total_steps += recording.steps.len();
            let label = spec.label.clone().unwrap_or_else(|| match tx.to {
                Some(to) => format!("call {}", short(&to)),
                None => "deploy".to_string(),
            });
            session.runs.push(TxRun { label, tx, initial, result, recording, offset, frozen });
        }
        Ok(session)
    }

    pub fn step_count(&self) -> usize {
        self.total_steps
    }

    fn locate(&self, global: usize) -> Option<(&TxRun, usize)> {
        self.runs.iter().rev().find(|r| r.offset <= global).and_then(|r| {
            let local = global - r.offset;
            (local < r.recording.steps.len()).then_some((r, local))
        })
    }

    /// Gas used by the whole transaction just before each step (including intrinsic gas).
    pub fn gas_used_series(&self) -> Vec<f64> {
        let mut out = Vec::with_capacity(self.total_steps);
        for r in &self.runs {
            for s in &r.recording.steps {
                let remaining = s.gas + r.frozen[s.frame];
                out.push(r.tx.gas_limit.saturating_sub(remaining) as f64);
            }
        }
        out
    }

    pub fn op_series(&self) -> Vec<u8> {
        self.runs.iter().flat_map(|r| r.recording.steps.iter().map(|s| s.op)).collect()
    }

    pub fn pc_series(&self) -> Vec<u32> {
        self.runs.iter().flat_map(|r| r.recording.steps.iter().map(|s| s.pc as u32)).collect()
    }

    /// Index into the summary's `codes` for each step.
    pub fn code_series(&self) -> Vec<u32> {
        self.runs
            .iter()
            .flat_map(|r| {
                r.recording.steps.iter().map(|s| self.code_index[&r.recording.frames[s.frame].code.hash()] as u32)
            })
            .collect()
    }

    pub fn depth_series(&self) -> Vec<u8> {
        self.runs.iter().flat_map(|r| r.recording.steps.iter().map(|s| s.depth.min(255) as u8)).collect()
    }

    /// Transactions, frames, results and disassembled code.
    pub fn summary(&self) -> Value {
        let txs: Vec<Value> = self.runs.iter().enumerate().map(|(i, r)| self.tx_summary(i, r)).collect();
        let codes: Vec<Value> = self
            .codes
            .iter()
            .map(|c| json!({ "hex": hex::encode_prefixed(c.bytes()), "listing": asm::disassemble(c.bytes()) }))
            .collect();
        json!({
            "txs": txs,
            "codes": codes,
            "stepCount": self.total_steps,
            "truncated": self.runs.iter().any(|r| r.recording.truncated),
        })
    }

    fn tx_summary(&self, index: usize, r: &TxRun) -> Value {
        let (status, success, gas_used, refunded, output, created, error) = match &r.result {
            Ok(res) => (
                status_text(&res.status),
                res.is_success(),
                res.gas_used,
                res.gas_refunded,
                hex::encode_prefixed(&res.output),
                res.created.map(|a| a.to_checksum()),
                None,
            ),
            Err(e) => ("rejected".to_string(), false, 0, 0, "0x".to_string(), None, Some(e.clone())),
        };
        let frames: Vec<Value> = r
            .recording
            .frames
            .iter()
            .map(|f| {
                json!({
                    "kind": f.kind,
                    "depth": f.depth,
                    "parent": f.parent,
                    "caller": f.caller.to_checksum(),
                    "address": f.address.to_checksum(),
                    "codeAddress": f.code_address.to_checksum(),
                    "value": word_hex(f.value),
                    "input": hex::encode_prefixed(&f.input),
                    "gasLimit": f.gas_limit,
                    "precompile": f.precompile.map(evmscope::precompiles::name),
                    "openedBy": f.opened_by.map(|s| s + r.offset),
                    "firstStep": f.first_step.map(|s| s + r.offset),
                    "code": self.code_index.get(&f.code.hash()),
                    "result": f.result.as_ref().map(|res| json!({
                        "status": status_text(&res.status),
                        "success": res.status.is_success(),
                        "output": hex::encode_prefixed(&res.output),
                        "gasLeft": res.gas_left,
                        "created": res.created.map(|a| a.to_checksum()),
                    })),
                })
            })
            .collect();
        let logs: Vec<Value> = r
            .recording
            .logs
            .iter()
            .map(|l| {
                json!({
                    "step": l.step + r.offset,
                    "address": l.log.address.to_checksum(),
                    "topics": l.log.topics.iter().map(|t| hex::encode_prefixed(t)).collect::<Vec<_>>(),
                    "data": hex::encode_prefixed(&l.log.data),
                    "reverted": l.reverted,
                })
            })
            .collect();
        json!({
            "index": index,
            "label": r.label,
            "from": r.tx.caller.to_checksum(),
            "to": r.tx.to.map(|a| a.to_checksum()),
            "value": word_hex(r.tx.value),
            "data": hex::encode_prefixed(&r.tx.data),
            "gasLimit": r.tx.gas_limit,
            "intrinsicGas": r.tx.intrinsic_gas(),
            "status": status,
            "success": success,
            "error": error,
            "gasUsed": gas_used,
            "gasRefunded": refunded,
            "output": output,
            "created": created,
            "firstStep": r.offset,
            "stepCount": r.recording.steps.len(),
            "frames": frames,
            "logs": logs,
        })
    }

    /// Full machine state before global step `index`, plus a plain-English description.
    pub fn step(&self, index: usize) -> Option<Value> {
        let (run, local) = self.locate(index)?;
        let rec = &run.recording;
        let s = &rec.steps[local];
        let frame = &rec.frames[s.frame];
        let next = rec.steps.get(local + 1).filter(|n| n.frame == s.frame);
        let forwarded = rec.frames.iter().find(|f| f.opened_by == Some(local)).map(|f| f.gas_limit);
        let storage = rec.storage_at(&run.initial, &frame.address, local);
        let original = run.initial.account(&frame.address).map(|a| a.storage.clone()).unwrap_or_default();
        let before = if local > 0 { rec.storage_at(&run.initial, &frame.address, local - 1) } else { original.clone() };
        let mut keys: Vec<&U256> = storage.keys().chain(original.keys()).collect();
        keys.sort();
        keys.dedup();
        let storage_rows: Vec<Value> = keys
            .into_iter()
            .map(|k| {
                let v = storage.get(k).copied().unwrap_or_default();
                json!({
                    "key": word_hex(*k),
                    "value": word_hex(v),
                    "dirty": original.get(k).copied().unwrap_or_default() != v,
                    "changed": before.get(k).copied().unwrap_or_default() != v,
                })
            })
            .collect();
        // The callee's gas includes the 2300 stipend for value transfers, which the protocol
        // adds; the caller only paid for the rest.
        let value_sent =
            (s.op == CALL || s.op == CALLCODE) && s.stack.len() >= 3 && !s.stack[s.stack.len() - 3].is_zero();
        let paid_forward = forwarded.map_or(0, |f| if value_sent { f.saturating_sub(2_300) } else { f });
        let own_cost = s.cost.saturating_sub(paid_forward);
        Some(json!({
            "index": index,
            "tx": self.runs.iter().position(|r| std::ptr::eq(r, run)),
            "frame": s.frame,
            "pc": s.pc,
            "op": opcode::name(s.op),
            "opByte": s.op,
            "inputs": opcode::info(s.op).map_or(0, |i| i.inputs),
            "gas": s.gas,
            "cost": own_cost,
            "forwarded": forwarded,
            "depth": s.depth,
            "refund": s.refund,
            "address": frame.address.to_checksum(),
            "code": self.code_index.get(&frame.code.hash()),
            "stack": s.stack.iter().rev().map(|v| word_hex(*v)).collect::<Vec<_>>(),
            "memory": hex::encode(rec.memory_at(local)),
            "storage": storage_rows,
            "describe": describe(s, next, frame.kind, rec, local),
        }))
    }
}

/// Gas held by each frame's ancestors while it runs: for the root 0; for a child, the
/// parent's own frozen amount plus what the parent had left right after its CALL/CREATE.
fn frozen_gas(rec: &Recording) -> Vec<u64> {
    let mut frozen = vec![0u64; rec.frames.len()];
    for (i, f) in rec.frames.iter().enumerate() {
        if let (Some(parent), Some(step)) = (f.parent, f.opened_by) {
            let s = &rec.steps[step];
            frozen[i] = frozen[parent] + s.gas.saturating_sub(s.cost);
        }
    }
    frozen
}

fn status_text(s: &evmscope::ExitStatus) -> String {
    match s {
        evmscope::ExitStatus::Halt(h) => format!("halted: {h}"),
        other => format!("{other:?}").to_lowercase(),
    }
}

fn short(a: &Address) -> String {
    let s = a.to_checksum();
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

fn small(v: U256) -> String {
    if v < U256::from(1_000_000u64) { v.to_string() } else { format!("{v:#x}") }
}

/// A one-line explanation of what the instruction does with its actual operands.
fn describe(s: &Step, next: Option<&Step>, kind: CallKind, rec: &Recording, local: usize) -> String {
    let arg = |n: usize| s.stack.len().checked_sub(n + 1).map(|i| s.stack[i]);
    let a = |n: usize| arg(n).map_or("?".to_string(), small);
    let result = next.and_then(|n| n.stack.last().copied()).map_or("?".to_string(), small);
    let op = s.op;
    let name = opcode::name(op);
    let binary = |sym: &str| format!("{} {sym} {} = {result}", a(0), a(1));
    match op {
        ADD => binary("+"),
        SUB => binary("−"),
        MUL => binary("×"),
        DIV | SDIV => binary("÷"),
        MOD | SMOD => binary("mod"),
        EXP => binary("^"),
        LT | SLT => binary("<"),
        GT | SGT => binary(">"),
        EQ => binary("=="),
        AND => binary("&"),
        OR => binary("|"),
        XOR => binary("xor"),
        SHL => format!("{} << {} = {result}", a(1), a(0)),
        SHR | SAR => format!("{} >> {} = {result}", a(1), a(0)),
        ISZERO => format!("is {} zero? → {result}", a(0)),
        NOT => format!("bitwise not of {}", a(0)),
        ADDMOD | MULMOD => {
            format!("({} {} {}) mod {} = {result}", a(0), if op == ADDMOD { "+" } else { "×" }, a(1), a(2))
        }
        KECCAK256 => format!("keccak256 of memory[{}..+{}] = {result}", a(0), a(1)),
        PUSH0..=PUSH32 => format!("push {result}"),
        DUP1..=DUP16 => format!("copy stack item {} to the top", op - DUP1 + 1),
        SWAP1..=SWAP16 => format!("swap the top with item {}", op - SWAP1 + 2),
        POP => format!("discard {}", a(0)),
        MLOAD => format!("load memory[{}..+32] = {result}", a(0)),
        MSTORE => format!("memory[{}..+32] = {}", a(0), a(1)),
        MSTORE8 => format!("memory[{}] = low byte of {}", a(0), a(1)),
        SLOAD => format!("read storage slot {} = {result}", a(0)),
        SSTORE => format!("write storage slot {} = {}", a(0), a(1)),
        TLOAD => format!("read transient slot {} = {result}", a(0)),
        TSTORE => format!("write transient slot {} = {} (cleared after the transaction)", a(0), a(1)),
        JUMP => format!("jump to {}", a(0)),
        JUMPI => {
            let taken = arg(1).is_some_and(|c| !c.is_zero());
            format!("jump to {} if {} ≠ 0 → {}", a(0), a(1), if taken { "taken" } else { "not taken" })
        }
        JUMPDEST => "jump target".to_string(),
        CALLDATALOAD => format!("read 32 bytes of calldata at {} = {result}", a(0)),
        CALLDATACOPY | CODECOPY | RETURNDATACOPY => {
            format!("copy {} bytes from offset {} to memory[{}]", a(2), a(1), a(0))
        }
        MCOPY => format!("copy {} bytes of memory from {} to {}", a(2), a(1), a(0)),
        CALL | CALLCODE | DELEGATECALL | STATICCALL => {
            let to =
                arg(1).map(Address::from_word).map_or(String::new(), |a| {
                    match evmscope::precompiles::precompile_id(&a) {
                        Some(id) => format!("the {} precompile", evmscope::precompiles::name(id)),
                        None => short(&a),
                    }
                });
            let child = rec.frames.iter().find(|f| f.opened_by == Some(local));
            let outcome = child.and_then(|c| c.result.as_ref()).map_or(String::new(), |r| {
                format!(" → {}", if r.status.is_success() { "succeeded" } else { "failed" })
            });
            format!("{} {to}{outcome}", name.to_lowercase())
        }
        CREATE | CREATE2 => {
            let child = rec.frames.iter().find(|f| f.opened_by == Some(local));
            match child.and_then(|c| c.result.as_ref()).and_then(|r| r.created) {
                Some(addr) => format!("deploy a contract → {}", short(&addr)),
                None => "deploy a contract → failed".to_string(),
            }
        }
        RETURN => match kind {
            CallKind::Create | CallKind::Create2 => format!("return {} bytes as the deployed code", a(1)),
            _ => format!("return memory[{}..+{}]", a(0), a(1)),
        },
        REVERT => format!("revert with memory[{}..+{}], undoing this call's changes", a(0), a(1)),
        STOP => "stop".to_string(),
        INVALID => "invalid instruction: halts and consumes all gas".to_string(),
        SELFDESTRUCT => "send all ether to the beneficiary and end".to_string(),
        LOG0..=LOG4 => format!("emit an event with {} topic(s) and {} bytes of data", op - LOG0, a(1)),
        _ => match opcode::info(op) {
            Some(i) if i.outputs == 1 && i.inputs == 0 => format!("push {result}"),
            Some(i) if i.outputs == 1 => format!("{} of {} = {result}", name.to_lowercase(), a(0)),
            Some(_) => name.to_lowercase(),
            None => format!("undefined opcode 0x{op:02x}: halts"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(src: &str, data: &str) -> Session {
        let code = hex::encode_prefixed(&asm::assemble(src).unwrap());
        let req: Request = serde_json::from_value(json!({
            "accounts": [{ "address": "0x000000000000000000000000000000000000c0de", "code": code }],
            "txs": [{ "to": "0x000000000000000000000000000000000000c0de", "data": data }],
        }))
        .unwrap();
        Session::run(req).unwrap()
    }

    #[test]
    fn steps_describe_and_track_storage() {
        let s = session("PUSH 2 PUSH 3 ADD PUSH0 SSTORE PUSH0 SLOAD", "0x");
        assert_eq!(s.step_count(), 8, "seven instructions plus the implicit STOP at the end of the code");
        let add = s.step(2).unwrap();
        assert_eq!(add["op"], "ADD");
        assert_eq!(add["describe"], "3 + 2 = 5");
        assert_eq!(add["stack"][0], "0x3", "top of stack first");
        let sload = s.step(6).unwrap();
        assert_eq!(sload["storage"][0]["value"], "0x5");
        assert_eq!(sload["storage"][0]["dirty"], true);
        assert_eq!(s.step(4).unwrap()["cost"], 22_100, "cold SSTORE of a fresh slot");
    }

    #[test]
    fn gas_series_counts_intrinsic_and_child_frames() {
        // Calls itself once (depth 0 → 1), then stops.
        let s = session(
            "PUSH0 CALLDATASIZE PUSH @inner JUMPI
             PUSH0 PUSH0 PUSH 1 PUSH0 PUSH0 ADDRESS GAS CALL STOP
             inner: JUMPDEST PUSH 7 PUSH0 SSTORE STOP",
            "0x",
        );
        let series = s.gas_used_series();
        assert_eq!(series[0], 21_000.0);
        assert!(series.windows(2).all(|w| w[1] + 2_300.0 >= w[0]), "gas used never drops (except the stipend)");
        let summary = s.summary();
        assert_eq!(summary["txs"][0]["frames"].as_array().unwrap().len(), 2);
        assert_eq!(summary["txs"][0]["success"], true);
    }

    #[test]
    fn later_transactions_can_target_created_contracts() {
        let runtime = asm::assemble("PUSH0 CALLDATALOAD PUSH0 SSTORE").unwrap();
        let init = asm::assemble(&format!(
            "PUSH @e - @r PUSH @r PUSH0 CODECOPY PUSH @e - @r PUSH0 RETURN r: .bytes {} e:",
            hex::encode_prefixed(&runtime)
        ))
        .unwrap();
        let req: Request = serde_json::from_value(json!({
            "txs": [
                { "data": hex::encode_prefixed(&init) },
                { "to": "$0", "data": "0x{$0}" },
            ],
        }))
        .unwrap();
        let s = Session::run(req).unwrap();
        let summary = s.summary();
        let created = summary["txs"][0]["created"].as_str().unwrap().to_lowercase();
        assert_eq!(summary["txs"][1]["to"].as_str().unwrap().to_lowercase(), created);
        let last = s.step(s.step_count() - 1).unwrap();
        assert_eq!(last["storage"][0]["value"].as_str().unwrap(), &created);
    }

    #[test]
    fn reverted_storage_is_restored_in_the_view() {
        let s = session("PUSH 9 PUSH0 SSTORE PUSH0 PUSH0 REVERT", "0x");
        let last = s.step(s.step_count() - 1).unwrap();
        assert_eq!(last["op"], "REVERT");
        assert_eq!(last["storage"][0]["value"], "0x9", "still written while REVERT runs");
        assert_eq!(s.summary()["txs"][0]["status"], "revert");
    }
}
