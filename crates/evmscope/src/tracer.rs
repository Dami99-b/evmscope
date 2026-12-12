//! Hooks for observing execution, plus a standard EIP-3155 JSON tracer.

use std::io::Write;
use std::sync::Arc;

use serde::Serialize;

use crate::bytecode::Bytecode;
use crate::interpreter::{CallKind, ExitStatus, Interpreter};
use crate::opcode;
use crate::primitives::{Address, U256, hex};
use crate::state::State;

/// Describes a frame as it starts. Sent for every call and create, including calls to
/// precompiles and to accounts without code (which run no instructions).
#[derive(Debug, Clone)]
pub struct FrameStart<'a> {
    pub kind: CallKind,
    pub depth: usize,
    pub caller: Address,
    pub address: Address,
    pub code_address: Address,
    pub value: U256,
    pub input: &'a [u8],
    pub gas_limit: u64,
    /// The code that will run (init code for creates). Empty for precompiles.
    pub code: Arc<Bytecode>,
    pub precompile: Option<u8>,
}

/// How a frame ended, after state has been committed or rolled back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FrameResult {
    pub status: ExitStatus,
    #[serde(serialize_with = "crate::state::ser_bytes")]
    pub output: Vec<u8>,
    pub gas_left: u64,
    /// Set for successful creates.
    pub created: Option<Address>,
}

/// Observes execution. Every method has an empty default, so a tracer only implements
/// the hooks it needs.
pub trait Tracer {
    fn frame_start(&mut self, _frame: &FrameStart<'_>) {}
    fn frame_end(&mut self, _result: &FrameResult, _state: &State) {}
    /// Before an instruction runs.
    fn step(&mut self, _interp: &Interpreter, _state: &State) {}
    /// After it ran (or halted). For `CALL`/`CREATE` this is before the child frame starts.
    fn step_end(&mut self, _interp: &Interpreter, _state: &State) {}
}

/// A tracer that does nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTracer;

impl Tracer for NoopTracer {}

/// Writes one JSON object per instruction in the EIP-3155 format used by geth, revm and
/// evmone, so traces can be diffed against other clients.
pub struct Eip3155Tracer<W: Write> {
    out: W,
    pending: Option<PendingStep>,
}

struct PendingStep {
    pc: usize,
    op: u8,
    gas: u64,
    mem_size: usize,
    stack: Vec<U256>,
    depth: usize,
    refund: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StepLine<'a> {
    pc: usize,
    op: u8,
    gas: String,
    gas_cost: String,
    mem_size: usize,
    stack: Vec<String>,
    depth: usize,
    refund: i64,
    op_name: &'a str,
}

impl<W: Write> Eip3155Tracer<W> {
    pub fn new(out: W) -> Self {
        Eip3155Tracer { out, pending: None }
    }

    pub fn into_inner(self) -> W {
        self.out
    }
}

impl<W: Write> Tracer for Eip3155Tracer<W> {
    fn step(&mut self, interp: &Interpreter, state: &State) {
        self.pending = Some(PendingStep {
            pc: interp.pc,
            op: interp.current_op(),
            gas: interp.gas.remaining,
            mem_size: interp.memory.len(),
            stack: interp.stack.as_slice().to_vec(),
            depth: interp.ctx.depth + 1,
            refund: state.refund(),
        });
    }

    fn step_end(&mut self, interp: &Interpreter, _state: &State) {
        let Some(p) = self.pending.take() else { return };
        let name = opcode::info(p.op).map_or("INVALID", |i| i.name);
        let line = StepLine {
            pc: p.pc,
            op: p.op,
            gas: format!("0x{:x}", p.gas),
            gas_cost: format!("0x{:x}", p.gas.saturating_sub(interp.gas.remaining)),
            mem_size: p.mem_size,
            stack: p.stack.iter().map(|v| format!("0x{v:x}")).collect(),
            depth: p.depth,
            refund: p.refund,
            op_name: name,
        };
        // Tracing must never change execution, so I/O errors are deliberately ignored.
        let _ = serde_json::to_writer(&mut self.out, &line);
        let _ = self.out.write_all(b"\n");
    }
}

/// Formats bytes as `0x`-prefixed hex.
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode_prefixed(bytes)
}
