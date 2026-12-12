//! Records a whole execution so it can be replayed in any order: a time-travel debugger.
//!
//! [`Recorder`] is a [`Tracer`] that snapshots the stack and memory before every
//! instruction (memory is only copied when it changed), and logs storage writes, events and
//! call frames. Afterwards the state at any step can be rebuilt without re-running anything.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Serialize;

use crate::bytecode::Bytecode;
use crate::interpreter::{CallKind, Interpreter};
use crate::opcode::SSTORE;
use crate::primitives::{Address, U256};
use crate::state::{Log, State};
use crate::tracer::{FrameResult, FrameStart, Tracer};

/// The machine state just before one instruction.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub frame: usize,
    pub pc: usize,
    pub op: u8,
    /// Gas remaining before the instruction.
    pub gas: u64,
    /// Gas the instruction used. For calls and creates this includes the gas handed to the
    /// child frame (see [`FrameRecord::gas_limit`]); unused gas comes back when it returns.
    pub cost: u64,
    pub depth: usize,
    /// Stack from bottom to top.
    pub stack: Vec<U256>,
    /// Index into [`Recording::memories`].
    pub memory: usize,
    pub refund: i64,
}

/// One call or create, including precompile calls and calls to accounts without code.
#[derive(Debug, Clone, Serialize)]
pub struct FrameRecord {
    pub kind: CallKind,
    pub depth: usize,
    pub parent: Option<usize>,
    pub caller: Address,
    pub address: Address,
    pub code_address: Address,
    pub value: U256,
    #[serde(serialize_with = "crate::state::ser_bytes")]
    pub input: Vec<u8>,
    pub gas_limit: u64,
    #[serde(skip)]
    pub code: Arc<Bytecode>,
    pub precompile: Option<u8>,
    /// The step that opened this frame (the `CALL`/`CREATE` in the parent), if any.
    pub opened_by: Option<usize>,
    /// The first step executed inside this frame, if it ran any code.
    pub first_step: Option<usize>,
    pub result: Option<FrameResult>,
}

/// A storage write, effective after step `step`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageWrite {
    pub step: usize,
    pub address: Address,
    pub key: U256,
    pub value: U256,
}

/// An emitted event.
#[derive(Debug, Clone, Serialize)]
pub struct RecordedLog {
    pub step: usize,
    pub frame: usize,
    pub log: Log,
    /// Set when the frame that emitted it (or an ancestor) was rolled back.
    pub reverted: bool,
}

/// Everything captured during one or more transactions.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Recording {
    pub steps: Vec<Step>,
    pub frames: Vec<FrameRecord>,
    #[serde(skip)]
    pub memories: Vec<Vec<u8>>,
    pub storage_writes: Vec<StorageWrite>,
    pub logs: Vec<RecordedLog>,
    /// True if the step limit was hit; frames and results are still complete.
    pub truncated: bool,
}

impl Recording {
    /// Storage of `address` just before `step` runs, starting from `initial` (the state
    /// before the transaction).
    pub fn storage_at(&self, initial: &State, address: &Address, step: usize) -> BTreeMap<U256, U256> {
        let mut storage = initial.account(address).map(|a| a.storage.clone()).unwrap_or_default();
        for w in self.storage_writes.iter().take_while(|w| w.step < step) {
            if w.address == *address {
                if w.value.is_zero() {
                    storage.remove(&w.key);
                } else {
                    storage.insert(w.key, w.value);
                }
            }
        }
        storage
    }

    /// Memory just before `step` runs.
    pub fn memory_at(&self, step: usize) -> &[u8] {
        self.steps.get(step).map_or(&[], |s| &self.memories[s.memory])
    }
}

/// A [`Tracer`] that builds a [`Recording`].
#[derive(Debug)]
pub struct Recorder {
    recording: Recording,
    max_steps: usize,
    open: Vec<usize>,
    last_memory: HashMap<usize, usize>,
    pending_sstore: Option<(Address, U256)>,
    logs_seen: usize,
}

impl Recorder {
    /// Records at most `max_steps` instructions (to bound memory use in a browser tab).
    pub fn new(max_steps: usize) -> Self {
        let recording = Recording { memories: vec![Vec::new()], ..Default::default() };
        Recorder {
            recording,
            max_steps,
            open: Vec::new(),
            last_memory: HashMap::new(),
            pending_sstore: None,
            logs_seen: 0,
        }
    }

    pub fn finish(self) -> Recording {
        self.recording
    }

    /// Call between transactions when recording several in a row.
    pub fn next_transaction(&mut self) {
        self.logs_seen = 0;
        self.open.clear();
    }

    fn recording_steps(&self) -> bool {
        self.recording.steps.len() < self.max_steps
    }
}

impl Tracer for Recorder {
    fn frame_start(&mut self, f: &FrameStart<'_>) {
        let index = self.recording.frames.len();
        let parent = self.open.last().copied();
        // The parent's CALL/CREATE is the latest recorded step (it ran just before this).
        let opened_by = parent.and_then(|p| {
            let last = self.recording.steps.len().checked_sub(1)?;
            (self.recording.steps[last].frame == p).then_some(last)
        });
        self.recording.frames.push(FrameRecord {
            kind: f.kind,
            depth: f.depth,
            parent,
            caller: f.caller,
            address: f.address,
            code_address: f.code_address,
            value: f.value,
            input: f.input.to_vec(),
            gas_limit: f.gas_limit,
            code: f.code.clone(),
            precompile: f.precompile,
            opened_by,
            first_step: None,
            result: None,
        });
        self.open.push(index);
    }

    fn frame_end(&mut self, result: &FrameResult, state: &State) {
        let Some(index) = self.open.pop() else { return };
        self.recording.frames[index].result = Some(result.clone());
        self.logs_seen = state.logs().len(); // a rollback may have removed logs
        if result.status.is_success() {
            return;
        }
        // Rolled back: mark this frame's events reverted and restore its storage writes.
        let Some(first) = self.recording.frames[index].first_step else { return };
        let effective = self.recording.steps.len().saturating_sub(1);
        for log in self.recording.logs.iter_mut().filter(|l| l.step >= first) {
            log.reverted = true;
        }
        let mut touched: Vec<(Address, U256)> =
            self.recording.storage_writes.iter().filter(|w| w.step >= first).map(|w| (w.address, w.key)).collect();
        touched.sort();
        touched.dedup();
        for (address, key) in touched {
            let value = state.sload(&address, key);
            self.recording.storage_writes.push(StorageWrite { step: effective, address, key, value });
        }
    }

    fn step(&mut self, interp: &Interpreter, state: &State) {
        let op = interp.current_op();
        self.pending_sstore =
            (op == SSTORE && interp.stack.len() >= 2).then(|| (interp.ctx.address, interp.stack.peek(0)));
        if !self.recording_steps() {
            self.recording.truncated = true;
            return;
        }
        let frame = *self.open.last().expect("steps run inside a frame");
        let rec = &mut self.recording;
        let memory = match self.last_memory.get(&frame) {
            Some(&m) if rec.memories[m] == interp.memory.as_slice() => m,
            _ if interp.memory.is_empty() => 0,
            _ => {
                rec.memories.push(interp.memory.as_slice().to_vec());
                rec.memories.len() - 1
            }
        };
        self.last_memory.insert(frame, memory);
        let index = rec.steps.len();
        let frame_rec = &mut rec.frames[frame];
        frame_rec.first_step.get_or_insert(index);
        rec.steps.push(Step {
            frame,
            pc: interp.pc,
            op,
            gas: interp.gas.remaining,
            cost: 0,
            depth: interp.ctx.depth,
            stack: interp.stack.as_slice().to_vec(),
            memory,
            refund: state.refund(),
        });
    }

    fn step_end(&mut self, interp: &Interpreter, state: &State) {
        let step = self.recording.steps.len().saturating_sub(1);
        if let Some(last) = self.recording.steps.last_mut()
            && !self.recording.truncated
        {
            last.cost = last.gas.saturating_sub(interp.gas.remaining);
        }
        if let Some((address, key)) = self.pending_sstore.take() {
            let value = state.sload(&address, key);
            self.recording.storage_writes.push(StorageWrite { step, address, key, value });
        }
        let logs = state.logs();
        if logs.len() > self.logs_seen {
            let frame = *self.open.last().expect("steps run inside a frame");
            for log in &logs[self.logs_seen..] {
                self.recording.logs.push(RecordedLog { step, frame, log: log.clone(), reverted: false });
            }
        }
        self.logs_seen = logs.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Evm, Transaction, asm};

    fn record(src: &str) -> Recording {
        let target = Address::from_low_u64(0xc0de);
        let mut evm = Evm::default();
        evm.state.deploy(target, asm::assemble(src).unwrap());
        let mut recorder = Recorder::new(10_000);
        evm.transact_with(&Transaction { to: Some(target), ..Default::default() }, &mut recorder).unwrap();
        recorder.finish()
    }

    #[test]
    fn memory_snapshots_are_shared_until_memory_changes() {
        let rec = record("PUSH 1 PUSH0 MSTORE PUSH 2 PUSH 3 POP POP");
        let distinct: std::collections::BTreeSet<usize> = rec.steps.iter().map(|s| s.memory).collect();
        assert_eq!(distinct.len(), 2, "empty memory, then one snapshot after MSTORE");
        assert_eq!(rec.memory_at(3)[31], 1);
    }

    #[test]
    fn a_reverted_child_marks_its_logs_and_restores_storage() {
        // Calls itself with one byte of calldata; the child writes, logs, then reverts.
        let rec = record(
            "CALLDATASIZE PUSH @child JUMPI
             PUSH0 PUSH0 PUSH 1 PUSH0 PUSH0 ADDRESS GAS CALL STOP
             child: JUMPDEST PUSH 5 PUSH0 SSTORE PUSH0 PUSH0 LOG0 PUSH0 PUSH0 REVERT",
        );
        assert_eq!(rec.frames.len(), 2);
        assert_eq!(rec.frames[1].opened_by.map(|s| rec.steps[s].op), Some(crate::opcode::CALL));
        assert!(rec.logs.iter().all(|l| l.reverted));
        let initial = State::new();
        let target = Address::from_low_u64(0xc0de);
        let last = rec.steps.len() - 1;
        assert!(rec.storage_at(&initial, &target, last).is_empty(), "the write is rolled back");
        let during = rec.storage_writes[0].step + 1;
        assert_eq!(rec.storage_at(&initial, &target, during).get(&U256::ZERO), Some(&U256::from(5)));
    }
}
