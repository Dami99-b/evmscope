//! Transaction execution: validation, the call-frame loop, value transfers, contract
//! creation, refunds and fees.

use std::sync::Arc;

use serde::Serialize;

use crate::bytecode::Bytecode;
use crate::env::{BlockEnv, Transaction, create_address, create2_address};
use crate::interpreter::{
    CallContext, CallKind, CallRequest, Control, CreateRequest, ExitStatus, Halt, Host, Interpreter, MAX_CALL_DEPTH,
    MAX_CODE_SIZE, MAX_INITCODE_SIZE,
};
use crate::precompiles::{self, LAST_PRECOMPILE};
use crate::primitives::{Address, U256, keccak256};
use crate::state::{Checkpoint, Log, State};
use crate::tracer::{FrameResult, FrameStart, NoopTracer, Tracer};

/// Why a transaction was rejected before execution. Rejected transactions change nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    #[error("gas limit {limit} is below the intrinsic cost {required}")]
    IntrinsicGasTooLow { required: u64, limit: u64 },
    #[error("gas limit {limit} exceeds the block gas limit {block}")]
    GasLimitAboveBlock { limit: u64, block: u64 },
    #[error("gas price is below the block base fee")]
    GasPriceBelowBaseFee,
    #[error("sender balance {have} is lower than the {need} required for gas and value")]
    InsufficientFunds { have: U256, need: U256 },
    #[error("init code is larger than 49152 bytes")]
    InitcodeTooLarge,
    #[error("sender nonce would overflow")]
    NonceOverflow,
}

/// The outcome of an executed transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TxResult {
    pub status: ExitStatus,
    /// Gas used after the refund, as charged to the sender.
    pub gas_used: u64,
    pub gas_refunded: u64,
    /// Return or revert data. For a successful deployment, the deployed code.
    #[serde(serialize_with = "crate::state::ser_bytes")]
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
    pub created: Option<Address>,
}

impl TxResult {
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }
}

/// Where a finished frame's result goes in its parent.
#[derive(Debug, Clone, Copy)]
enum Landing {
    Call { ret_offset: usize, ret_len: usize },
    Create { address: Address },
}

struct Frame {
    interp: Interpreter,
    checkpoint: Checkpoint,
    landing: Landing,
}

enum Started {
    Frame(Box<Frame>),
    Done(FrameResult),
}

/// A fully resolved message for a new call frame.
struct Message {
    kind: CallKind,
    caller: Address,
    address: Address,
    code_address: Address,
    value: U256,
    /// Actual wei movement `(from, to, amount)`; `None` for `DELEGATECALL` and `STATICCALL`.
    transfer: Option<(Address, Address, U256)>,
    input: Vec<u8>,
    gas_limit: u64,
    is_static: bool,
    depth: usize,
}

/// An Ethereum Virtual Machine (Cancun rules) over an in-memory world state.
#[derive(Debug, Clone, Default)]
pub struct Evm {
    pub state: State,
    pub block: BlockEnv,
}

impl Evm {
    pub fn new(state: State, block: BlockEnv) -> Self {
        Evm { state, block }
    }

    /// Executes a transaction and commits its effects.
    pub fn transact(&mut self, tx: &Transaction) -> Result<TxResult, TxError> {
        self.transact_with(tx, &mut NoopTracer)
    }

    /// Executes a transaction, reporting every frame and instruction to `tracer`.
    pub fn transact_with(&mut self, tx: &Transaction, tracer: &mut dyn Tracer) -> Result<TxResult, TxError> {
        let intrinsic = self.validate(tx)?;
        let max_fee = U256::from(tx.gas_limit) * tx.gas_price;

        self.state.begin_tx();
        if !max_fee.is_zero() {
            let balance = self.state.balance(&tx.caller);
            self.state.set_balance(tx.caller, balance - max_fee);
        }

        // EIP-2929 / EIP-3651: these start warm.
        self.state.warm_account(tx.caller);
        self.state.warm_account(self.block.coinbase);
        for id in 1..=LAST_PRECOMPILE {
            self.state.warm_account(Address::from_low_u64(id as u64));
        }
        for (address, keys) in &tx.access_list {
            self.state.warm_account(*address);
            for key in keys {
                self.state.warm_slot(*address, *key);
            }
        }

        let gas = tx.gas_limit - intrinsic;
        let root = match tx.to {
            Some(to) => {
                self.state.warm_account(to);
                self.state.bump_nonce(tx.caller);
                let msg = Message {
                    kind: CallKind::Call,
                    caller: tx.caller,
                    address: to,
                    code_address: to,
                    value: tx.value,
                    transfer: Some((tx.caller, to, tx.value)),
                    input: tx.data.clone(),
                    gas_limit: gas,
                    is_static: false,
                    depth: 0,
                };
                self.start_call(msg, Landing::Call { ret_offset: 0, ret_len: 0 }, tracer)
            }
            None => self.start_create(
                CreateRequest {
                    kind: CallKind::Create,
                    salt: None,
                    value: tx.value,
                    init_code: tx.data.clone(),
                    gas_limit: gas,
                },
                tx.caller,
                0,
                tracer,
            ),
        };
        let result = self.run_frames(root, tx, tracer);

        let gas_used = tx.gas_limit - result.gas_left;
        let refund = (self.state.refund().max(0) as u64).min(gas_used / 5); // EIP-3529 cap
        let gas_used = gas_used - refund;
        if !tx.gas_price.is_zero() {
            let unused = U256::from(tx.gas_limit - gas_used) * tx.gas_price;
            self.state.mint(tx.caller, unused);
            let tip = U256::from(gas_used) * (tx.gas_price - self.block.basefee);
            self.state.mint(self.block.coinbase, tip);
        }
        let logs = self.state.end_tx();
        Ok(TxResult {
            status: result.status,
            gas_used,
            gas_refunded: refund,
            output: result.output,
            logs,
            created: result.created,
        })
    }

    /// Checks a transaction can be included. Returns its intrinsic gas.
    fn validate(&self, tx: &Transaction) -> Result<u64, TxError> {
        if tx.to.is_none() && tx.data.len() > MAX_INITCODE_SIZE {
            return Err(TxError::InitcodeTooLarge);
        }
        let intrinsic = tx.intrinsic_gas();
        if tx.gas_limit < intrinsic {
            return Err(TxError::IntrinsicGasTooLow { required: intrinsic, limit: tx.gas_limit });
        }
        if tx.gas_limit > self.block.gas_limit {
            return Err(TxError::GasLimitAboveBlock { limit: tx.gas_limit, block: self.block.gas_limit });
        }
        if tx.gas_price < self.block.basefee {
            return Err(TxError::GasPriceBelowBaseFee);
        }
        let have = self.state.balance(&tx.caller);
        let need = (U256::from(tx.gas_limit) * tx.gas_price).saturating_add(tx.value);
        if have < need {
            return Err(TxError::InsufficientFunds { have, need });
        }
        if self.state.nonce(&tx.caller) == u64::MAX {
            return Err(TxError::NonceOverflow);
        }
        Ok(intrinsic)
    }

    /// Runs frames until the root frame finishes. Child frames are kept on an explicit
    /// stack instead of the native call stack.
    fn run_frames(&mut self, root: Started, tx: &Transaction, tracer: &mut dyn Tracer) -> FrameResult {
        let mut frames = match root {
            Started::Done(result) => return result,
            Started::Frame(frame) => vec![*frame],
        };
        loop {
            let frame = frames.last_mut().expect("loop exits when the root frame finishes");
            let control = {
                let mut host = Host { state: &mut self.state, block: &self.block, tx };
                loop {
                    tracer.step(&frame.interp, host.state);
                    let control = frame.interp.step(&mut host);
                    tracer.step_end(&frame.interp, host.state);
                    if !matches!(control, Control::Continue) {
                        break control;
                    }
                }
            };
            match control {
                Control::Continue => unreachable!(),
                Control::Call(req) => {
                    let landing = Landing::Call { ret_offset: req.ret_offset, ret_len: req.ret_len };
                    let msg = message_for(&frame.interp.ctx, req);
                    match self.start_call(msg, landing, tracer) {
                        Started::Frame(child) => frames.push(*child),
                        Started::Done(result) => land(&mut frame.interp, landing, &result),
                    }
                }
                Control::Create(req) => {
                    let (creator, depth) = (frame.interp.ctx.address, frame.interp.ctx.depth + 1);
                    match self.start_create(req, creator, depth, tracer) {
                        Started::Frame(child) => frames.push(*child),
                        Started::Done(result) => {
                            let landing = Landing::Create { address: result.created.unwrap_or_default() };
                            land(&mut frame.interp, landing, &result);
                        }
                    }
                }
                Control::Exit(status, output) => {
                    let done = frames.pop().expect("a frame is running");
                    let result = self.finish_frame(&done, status, output);
                    tracer.frame_end(&result, &self.state);
                    match frames.last_mut() {
                        None => return result,
                        Some(parent) => land(&mut parent.interp, done.landing, &result),
                    }
                }
            }
        }
    }

    fn start_call(&mut self, msg: Message, landing: Landing, tracer: &mut dyn Tracer) -> Started {
        let precompile = precompiles::precompile_id(&msg.code_address);
        let code = if precompile.is_some() { Arc::default() } else { self.state.code(&msg.code_address) };
        tracer.frame_start(&FrameStart {
            kind: msg.kind,
            depth: msg.depth,
            caller: msg.caller,
            address: msg.address,
            code_address: msg.code_address,
            value: msg.value,
            input: &msg.input,
            gas_limit: msg.gas_limit,
            code: code.clone(),
            precompile,
        });
        let early = |status: Halt, gas_left: u64| FrameResult {
            status: ExitStatus::Halt(status),
            output: Vec::new(),
            gas_left,
            created: None,
        };

        if msg.depth > MAX_CALL_DEPTH {
            return self.done(early(Halt::CallTooDeep, msg.gas_limit), tracer);
        }
        if let Some((from, _, value)) = msg.transfer
            && self.state.balance(&from) < value
        {
            return self.done(early(Halt::InsufficientBalance, msg.gas_limit), tracer);
        }
        let checkpoint = self.state.checkpoint();
        if let Some((from, to, value)) = msg.transfer {
            self.state.transfer(from, to, value);
        }

        if let Some(id) = precompile {
            let result = match precompiles::run(id, &msg.input, msg.gas_limit) {
                Ok((cost, output)) => {
                    FrameResult { status: ExitStatus::Return, output, gas_left: msg.gas_limit - cost, created: None }
                }
                Err(halt) => {
                    self.state.revert_to(checkpoint);
                    early(halt, 0)
                }
            };
            return self.done(result, tracer);
        }
        if code.is_empty() {
            let result =
                FrameResult { status: ExitStatus::Stop, output: Vec::new(), gas_left: msg.gas_limit, created: None };
            return self.done(result, tracer);
        }

        let ctx = CallContext {
            kind: msg.kind,
            address: msg.address,
            code_address: msg.code_address,
            caller: msg.caller,
            value: msg.value,
            input: msg.input,
            is_static: msg.is_static,
            depth: msg.depth,
        };
        Started::Frame(Box::new(Frame { interp: Interpreter::new(code, ctx, msg.gas_limit), checkpoint, landing }))
    }

    fn start_create(&mut self, req: CreateRequest, creator: Address, depth: usize, tracer: &mut dyn Tracer) -> Started {
        let nonce = self.state.nonce(&creator);
        let address = match req.salt {
            None => create_address(creator, nonce),
            Some(salt) => create2_address(creator, salt, keccak256(&req.init_code)),
        };
        let code = Arc::new(Bytecode::new(req.init_code));
        tracer.frame_start(&FrameStart {
            kind: req.kind,
            depth,
            caller: creator,
            address,
            code_address: address,
            value: req.value,
            input: &[],
            gas_limit: req.gas_limit,
            code: code.clone(),
            precompile: None,
        });
        let fail = |status: Halt, gas_left: u64| FrameResult {
            status: ExitStatus::Halt(status),
            output: Vec::new(),
            gas_left,
            created: None,
        };

        if depth > MAX_CALL_DEPTH {
            return self.done(fail(Halt::CallTooDeep, req.gas_limit), tracer);
        }
        if self.state.balance(&creator) < req.value {
            return self.done(fail(Halt::InsufficientBalance, req.gas_limit), tracer);
        }
        if nonce == u64::MAX {
            return self.done(fail(Halt::NonceOverflow, req.gas_limit), tracer);
        }
        self.state.bump_nonce(creator);
        self.state.warm_account(address);
        if self.state.nonce(&address) != 0 || !self.state.code(&address).is_empty() {
            return self.done(fail(Halt::CreateCollision, 0), tracer);
        }

        let checkpoint = self.state.checkpoint();
        self.state.create_account(address);
        self.state.transfer(creator, address, req.value);

        let ctx = CallContext {
            kind: req.kind,
            address,
            code_address: address,
            caller: creator,
            value: req.value,
            input: Vec::new(),
            is_static: false,
            depth,
        };
        let frame = Frame {
            interp: Interpreter::new(code, ctx, req.gas_limit),
            checkpoint,
            landing: Landing::Create { address },
        };
        if frame.interp.code.is_empty() {
            let result = self.finish_frame(&frame, ExitStatus::Stop, Vec::new());
            return self.done(result, tracer);
        }
        Started::Frame(Box::new(frame))
    }

    fn done(&mut self, result: FrameResult, tracer: &mut dyn Tracer) -> Started {
        tracer.frame_end(&result, &self.state);
        Started::Done(result)
    }

    /// Applies the end-of-frame rules: code deposit for creates, then commit or roll back.
    fn finish_frame(&mut self, frame: &Frame, mut status: ExitStatus, mut output: Vec<u8>) -> FrameResult {
        let mut gas_left = frame.interp.gas.remaining;
        let mut created = None;
        if let Landing::Create { address } = frame.landing
            && status.is_success()
        {
            let deposit = 200 * output.len() as u64;
            let failure = if output.len() > MAX_CODE_SIZE {
                Some(Halt::CodeTooLarge)
            } else if output.first() == Some(&0xef) {
                Some(Halt::InvalidCodePrefix) // EIP-3541
            } else if gas_left < deposit {
                Some(Halt::OutOfGas)
            } else {
                None
            };
            match failure {
                Some(halt) => status = ExitStatus::Halt(halt),
                None => {
                    gas_left -= deposit;
                    self.state.set_code(address, output.clone());
                    created = Some(address);
                }
            }
        }
        match status {
            ExitStatus::Revert => self.state.revert_to(frame.checkpoint),
            ExitStatus::Halt(_) => {
                self.state.revert_to(frame.checkpoint);
                gas_left = 0;
                output.clear();
            }
            _ => {}
        }
        FrameResult { status, output, gas_left, created }
    }
}

/// Builds the child context for a `CALL`-family request.
fn message_for(parent: &CallContext, req: CallRequest) -> Message {
    let depth = parent.depth + 1;
    let (caller, address, value, transfer, is_static) = match req.kind {
        CallKind::Call => {
            (parent.address, req.target, req.value, Some((parent.address, req.target, req.value)), parent.is_static)
        }
        CallKind::CallCode => (
            parent.address,
            parent.address,
            req.value,
            Some((parent.address, parent.address, req.value)),
            parent.is_static,
        ),
        CallKind::DelegateCall => (parent.caller, parent.address, parent.value, None, parent.is_static),
        _ => (parent.address, req.target, U256::ZERO, None, true),
    };
    Message {
        kind: req.kind,
        caller,
        address,
        code_address: req.target,
        value,
        transfer,
        input: req.input,
        gas_limit: req.gas_limit,
        is_static,
        depth,
    }
}

/// Delivers a child's result to its parent: unused gas, return data, memory and the
/// success flag or new address on the stack.
fn land(parent: &mut Interpreter, landing: Landing, result: &FrameResult) {
    parent.gas.remaining += result.gas_left;
    match landing {
        Landing::Call { ret_offset, ret_len } => {
            let n = ret_len.min(result.output.len());
            if n > 0 {
                parent.memory.write(ret_offset, &result.output[..n]);
            }
            parent.return_data = result.output.clone();
            parent.stack.push(U256::from(result.status.is_success() as u8));
        }
        Landing::Create { .. } => match result.created {
            Some(address) => {
                parent.return_data.clear();
                parent.stack.push(address.to_word());
            }
            None => {
                parent.return_data =
                    if result.status == ExitStatus::Revert { result.output.clone() } else { Vec::new() };
                parent.stack.push(U256::ZERO);
            }
        },
    }
}
