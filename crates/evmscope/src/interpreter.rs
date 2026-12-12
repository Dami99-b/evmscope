//! Executes the instructions of a single call frame.
//!
//! The interpreter never recurses. When it reaches `CALL`, `CREATE` and friends it hands a
//! request back to [`crate::evm::Evm`], which runs the child frame and later resumes this one.
//! That keeps deep call chains off the native stack (important under WebAssembly) and lets a
//! debugger observe every frame in order.

use std::sync::Arc;

use serde::Serialize;

use crate::bytecode::Bytecode;
use crate::env::{BlockEnv, Transaction};
use crate::machine::{Gas, Memory, STACK_LIMIT, Stack, copy_gas, mem_range, memory_gas};
use crate::opcode::{self, *};
use crate::primitives::{Address, U256, i256, keccak256, words};
use crate::state::{Log, State};

/// Largest deployable contract (EIP-170).
pub const MAX_CODE_SIZE: usize = 24_576;
/// Largest init code (EIP-3860).
pub const MAX_INITCODE_SIZE: usize = 2 * MAX_CODE_SIZE;
/// Deepest allowed call depth.
pub const MAX_CALL_DEPTH: usize = 1024;

/// Everything outside the frame that instructions can read or change.
pub struct Host<'a> {
    pub state: &'a mut State,
    pub block: &'a BlockEnv,
    pub tx: &'a Transaction,
}

/// How a frame was entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
    Create,
    Create2,
}

impl CallKind {
    pub fn is_create(self) -> bool {
        matches!(self, CallKind::Create | CallKind::Create2)
    }
}

/// The execution context of a frame (what `ADDRESS`, `CALLER`, `CALLVALUE` and friends see).
#[derive(Debug, Clone)]
pub struct CallContext {
    pub kind: CallKind,
    /// The account whose storage and balance this frame uses.
    pub address: Address,
    /// The account the code came from (differs from `address` for `DELEGATECALL`/`CALLCODE`).
    pub code_address: Address,
    pub caller: Address,
    pub value: U256,
    pub input: Vec<u8>,
    pub is_static: bool,
    /// 0 for the transaction's own frame.
    pub depth: usize,
}

/// Why execution stopped with an error. All of these consume the frame's remaining gas,
/// except the "failed before running" cases noted below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
pub enum Halt {
    #[error("out of gas")]
    OutOfGas,
    #[error("stack underflow")]
    StackUnderflow,
    #[error("stack overflow")]
    StackOverflow,
    #[error("jump to an invalid destination")]
    InvalidJump,
    #[error("invalid opcode 0x{0:02x}")]
    InvalidOpcode(u8),
    #[error("state change inside STATICCALL")]
    StaticStateChange,
    #[error("RETURNDATACOPY out of bounds")]
    ReturnDataOutOfBounds,
    #[error("init code larger than 49152 bytes")]
    InitcodeTooLarge,
    #[error("deployed code larger than 24576 bytes")]
    CodeTooLarge,
    #[error("deployed code starts with 0xEF")]
    InvalidCodePrefix,
    #[error("contract address already in use")]
    CreateCollision,
    #[error("precompile failed")]
    PrecompileFailed,
    #[error("precompile 0x{0:02x} is not implemented by evmscope")]
    UnsupportedPrecompile(u8),
    /// Failed before running; gas is returned to the caller.
    #[error("call depth limit reached")]
    CallTooDeep,
    /// Failed before running; gas is returned to the caller.
    #[error("insufficient balance for transfer")]
    InsufficientBalance,
    /// Failed before running; gas is returned to the caller.
    #[error("nonce overflow")]
    NonceOverflow,
}

/// How a frame ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "reason")]
pub enum ExitStatus {
    Stop,
    Return,
    SelfDestruct,
    Revert,
    Halt(Halt),
}

impl ExitStatus {
    pub fn is_success(self) -> bool {
        matches!(self, ExitStatus::Stop | ExitStatus::Return | ExitStatus::SelfDestruct)
    }
}

/// A sub-call requested by `CALL`, `CALLCODE`, `DELEGATECALL` or `STATICCALL`.
#[derive(Debug, Clone)]
pub(crate) struct CallRequest {
    pub kind: CallKind,
    pub target: Address,
    pub value: U256,
    pub input: Vec<u8>,
    /// Gas for the callee, including the 2300 stipend for value transfers.
    pub gas_limit: u64,
    pub ret_offset: usize,
    pub ret_len: usize,
}

/// A contract creation requested by `CREATE` or `CREATE2`.
#[derive(Debug, Clone)]
pub(crate) struct CreateRequest {
    pub kind: CallKind,
    pub salt: Option<U256>,
    pub value: U256,
    pub init_code: Vec<u8>,
    pub gas_limit: u64,
}

/// What the interpreter needs from the outside after one instruction.
#[derive(Debug)]
pub(crate) enum Control {
    Continue,
    Call(CallRequest),
    Create(CreateRequest),
    Exit(ExitStatus, Vec<u8>),
}

/// The state of one executing frame.
#[derive(Debug, Clone)]
pub struct Interpreter {
    pub code: Arc<Bytecode>,
    pub pc: usize,
    pub stack: Stack,
    pub memory: Memory,
    pub gas: Gas,
    /// Output of the most recent sub-call (`RETURNDATASIZE` / `RETURNDATACOPY`).
    pub return_data: Vec<u8>,
    pub ctx: CallContext,
}

type Res<T = ()> = Result<T, Halt>;

impl Interpreter {
    pub fn new(code: Arc<Bytecode>, ctx: CallContext, gas_limit: u64) -> Self {
        Interpreter {
            code,
            pc: 0,
            stack: Stack::new(),
            memory: Memory::default(),
            gas: Gas::new(gas_limit),
            return_data: Vec::new(),
            ctx,
        }
    }

    /// The opcode about to execute.
    pub fn current_op(&self) -> u8 {
        self.code.op_at(self.pc)
    }

    /// Executes one instruction. On an exceptional halt all remaining gas is consumed.
    pub(crate) fn step(&mut self, host: &mut Host<'_>) -> Control {
        match self.exec(host) {
            Ok(control) => control,
            Err(halt) => {
                self.gas.remaining = 0;
                Control::Exit(ExitStatus::Halt(halt), Vec::new())
            }
        }
    }

    fn charge(&mut self, gas: u64) -> Res {
        if self.gas.charge(gas) { Ok(()) } else { Err(Halt::OutOfGas) }
    }

    /// Charges for growing memory to cover `offset..offset + len`, then grows it.
    fn expand(&mut self, offset: usize, len: usize) -> Res {
        if len == 0 {
            return Ok(());
        }
        let end = offset as u64 + len as u64;
        let new_words = words(end);
        let old_words = (self.memory.len() / 32) as u64;
        if new_words > old_words {
            self.charge(memory_gas(new_words) - memory_gas(old_words))?;
            self.memory.grow_to(end as usize);
        }
        Ok(())
    }

    /// Validates a stack `(offset, len)` pair, then pays for and performs memory growth.
    fn mem(&mut self, offset: U256, len: U256) -> Res<(usize, usize)> {
        let (o, l) = mem_range(offset, len).ok_or(Halt::OutOfGas)?;
        self.expand(o, l)?;
        Ok((o, l))
    }

    /// EIP-2929 account access: 2600 gas the first time in a transaction, 100 after.
    fn access_account(&mut self, host: &mut Host<'_>, address: Address) -> Res {
        let cold = host.state.warm_account(address);
        self.charge(if cold { 2600 } else { 100 })
    }

    fn pop(&mut self) -> U256 {
        self.stack.pop()
    }

    fn push(&mut self, v: U256) {
        self.stack.push(v)
    }

    fn binop(&mut self, f: impl FnOnce(U256, U256) -> U256) {
        let a = self.pop();
        let b = self.pop();
        self.push(f(a, b));
    }

    fn push_bool(&mut self, b: bool) {
        self.push(U256::from(b as u8));
    }

    fn exec(&mut self, host: &mut Host<'_>) -> Res<Control> {
        let pc = self.pc;
        let op = self.code.op_at(pc);
        let info = opcode::info(op).ok_or(Halt::InvalidOpcode(op))?;
        let height = self.stack.len();
        if height < info.inputs as usize {
            return Err(Halt::StackUnderflow);
        }
        if height - info.inputs as usize + info.outputs as usize > STACK_LIMIT {
            return Err(Halt::StackOverflow);
        }
        self.charge(info.gas as u64)?;
        self.pc = pc + 1;

        match op {
            STOP => return Ok(Control::Exit(ExitStatus::Stop, Vec::new())),

            // ---- Arithmetic ----
            ADD => self.binop(|a, b| a.wrapping_add(b)),
            MUL => self.binop(|a, b| a.wrapping_mul(b)),
            SUB => self.binop(|a, b| a.wrapping_sub(b)),
            DIV => self.binop(|a, b| if b.is_zero() { U256::ZERO } else { a / b }),
            SDIV => self.binop(i256::div),
            MOD => self.binop(|a, b| if b.is_zero() { U256::ZERO } else { a % b }),
            SMOD => self.binop(i256::rem),
            ADDMOD | MULMOD => {
                let (a, b, n) = (self.pop(), self.pop(), self.pop());
                let r = if n.is_zero() {
                    U256::ZERO
                } else if op == ADDMOD {
                    a.add_mod(b, n)
                } else {
                    a.mul_mod(b, n)
                };
                self.push(r);
            }
            EXP => {
                let (base, exp) = (self.pop(), self.pop());
                self.charge(50 * exp.bit_len().div_ceil(8) as u64)?;
                self.push(base.wrapping_pow(exp));
            }
            SIGNEXTEND => {
                let (b, x) = (self.pop(), self.pop());
                let r = if b < U256::from(31) {
                    let bit = b.to::<usize>() * 8 + 7;
                    let mask = (U256::from(1) << (bit + 1)) - U256::from(1);
                    if x.bit(bit) { x | !mask } else { x & mask }
                } else {
                    x
                };
                self.push(r);
            }

            // ---- Comparison and bitwise ----
            LT => {
                let (a, b) = (self.pop(), self.pop());
                self.push_bool(a < b);
            }
            GT => {
                let (a, b) = (self.pop(), self.pop());
                self.push_bool(a > b);
            }
            SLT => {
                let (a, b) = (self.pop(), self.pop());
                self.push_bool(i256::lt(a, b));
            }
            SGT => {
                let (a, b) = (self.pop(), self.pop());
                self.push_bool(i256::lt(b, a));
            }
            EQ => {
                let (a, b) = (self.pop(), self.pop());
                self.push_bool(a == b);
            }
            ISZERO => {
                let a = self.pop();
                self.push_bool(a.is_zero());
            }
            AND => self.binop(|a, b| a & b),
            OR => self.binop(|a, b| a | b),
            XOR => self.binop(|a, b| a ^ b),
            NOT => {
                let a = self.pop();
                self.push(!a);
            }
            BYTE => self.binop(|i, x| {
                if i < U256::from(32) { U256::from(x.to_be_bytes::<32>()[i.to::<usize>()]) } else { U256::ZERO }
            }),
            SHL => self.binop(|shift, v| if shift < U256::from(256) { v << shift.to::<usize>() } else { U256::ZERO }),
            SHR => self.binop(|shift, v| if shift < U256::from(256) { v >> shift.to::<usize>() } else { U256::ZERO }),
            SAR => self.binop(|shift, v| {
                let negative = v.bit(255);
                match (shift < U256::from(256), negative) {
                    (true, false) => v >> shift.to::<usize>(),
                    (true, true) => !((!v) >> shift.to::<usize>()),
                    (false, false) => U256::ZERO,
                    (false, true) => U256::MAX,
                }
            }),

            KECCAK256 => {
                let (offset, len) = (self.pop(), self.pop());
                let (o, l) = self.mem(offset, len)?;
                self.charge(6 * words(l as u64))?;
                let hash = keccak256(self.memory.slice(o, l));
                self.push(U256::from_be_bytes(hash));
            }

            // ---- Environment ----
            ADDRESS => self.push(self.ctx.address.to_word()),
            BALANCE => {
                let a = Address::from_word(self.pop());
                self.access_account(host, a)?;
                self.push(host.state.balance(&a));
            }
            ORIGIN => self.push(host.tx.caller.to_word()),
            CALLER => self.push(self.ctx.caller.to_word()),
            CALLVALUE => self.push(self.ctx.value),
            CALLDATALOAD => {
                let i = self.pop();
                let mut word = [0u8; 32];
                if let Ok(i) = usize::try_from(i) {
                    let input = &self.ctx.input;
                    if i < input.len() {
                        let n = (input.len() - i).min(32);
                        word[..n].copy_from_slice(&input[i..i + n]);
                    }
                }
                self.push(U256::from_be_bytes(word));
            }
            CALLDATASIZE => self.push(U256::from(self.ctx.input.len())),
            CALLDATACOPY => {
                let (dest, offset, len) = (self.pop(), self.pop(), self.pop());
                let (d, l) = self.mem(dest, len)?;
                self.charge(copy_gas(l))?;
                self.memory.write_padded(d, &self.ctx.input, offset, l);
            }
            CODESIZE => self.push(U256::from(self.code.len())),
            CODECOPY => {
                let (dest, offset, len) = (self.pop(), self.pop(), self.pop());
                let (d, l) = self.mem(dest, len)?;
                self.charge(copy_gas(l))?;
                self.memory.write_padded(d, self.code.bytes(), offset, l);
            }
            GASPRICE => self.push(host.tx.gas_price),
            EXTCODESIZE => {
                let a = Address::from_word(self.pop());
                self.access_account(host, a)?;
                self.push(U256::from(host.state.code(&a).len()));
            }
            EXTCODECOPY => {
                let a = Address::from_word(self.pop());
                let (dest, offset, len) = (self.pop(), self.pop(), self.pop());
                self.access_account(host, a)?;
                let (d, l) = self.mem(dest, len)?;
                self.charge(copy_gas(l))?;
                let code = host.state.code(&a);
                self.memory.write_padded(d, code.bytes(), offset, l);
            }
            RETURNDATASIZE => self.push(U256::from(self.return_data.len())),
            RETURNDATACOPY => {
                let (dest, offset, len) = (self.pop(), self.pop(), self.pop());
                let (d, l) = self.mem(dest, len)?;
                self.charge(copy_gas(l))?;
                let start = usize::try_from(offset).map_err(|_| Halt::ReturnDataOutOfBounds)?;
                let end = start.checked_add(l).ok_or(Halt::ReturnDataOutOfBounds)?;
                if end > self.return_data.len() {
                    return Err(Halt::ReturnDataOutOfBounds);
                }
                if l > 0 {
                    self.memory.write(d, &self.return_data[start..end]);
                }
            }
            EXTCODEHASH => {
                let a = Address::from_word(self.pop());
                self.access_account(host, a)?;
                self.push(U256::from_be_bytes(host.state.code_hash(&a)));
            }

            // ---- Block ----
            BLOCKHASH => {
                let n = self.pop();
                let current = host.block.number;
                let hash = match u64::try_from(n) {
                    Ok(n) if n < current && current - n <= 256 => U256::from_be_bytes(host.block.block_hash(n)),
                    _ => U256::ZERO,
                };
                self.push(hash);
            }
            COINBASE => self.push(host.block.coinbase.to_word()),
            TIMESTAMP => self.push(U256::from(host.block.timestamp)),
            NUMBER => self.push(U256::from(host.block.number)),
            PREVRANDAO => self.push(host.block.prevrandao),
            GASLIMIT => self.push(U256::from(host.block.gas_limit)),
            CHAINID => self.push(U256::from(host.block.chain_id)),
            SELFBALANCE => self.push(host.state.balance(&self.ctx.address)),
            BASEFEE => self.push(host.block.basefee),
            BLOBHASH => {
                let i = self.pop();
                let hash = usize::try_from(i)
                    .ok()
                    .and_then(|i| host.tx.blob_hashes.get(i))
                    .map_or(U256::ZERO, |h| U256::from_be_bytes(*h));
                self.push(hash);
            }
            BLOBBASEFEE => self.push(host.block.blob_base_fee),

            // ---- Stack, memory, storage, flow ----
            POP => {
                self.pop();
            }
            MLOAD => {
                let offset = self.pop();
                let (o, _) = self.mem(offset, U256::from(32))?;
                let word = U256::from_be_slice(self.memory.slice(o, 32));
                self.push(word);
            }
            MSTORE => {
                let (offset, value) = (self.pop(), self.pop());
                let (o, _) = self.mem(offset, U256::from(32))?;
                self.memory.write(o, &value.to_be_bytes::<32>());
            }
            MSTORE8 => {
                let (offset, value) = (self.pop(), self.pop());
                let (o, _) = self.mem(offset, U256::from(1))?;
                self.memory.write(o, &[value.as_limbs()[0] as u8]);
            }
            SLOAD => {
                let key = self.pop();
                let cold = host.state.warm_slot(self.ctx.address, key);
                self.charge(if cold { 2100 } else { 100 })?;
                self.push(host.state.sload(&self.ctx.address, key));
            }
            SSTORE => self.sstore(host)?,
            JUMP => {
                let dest = self.pop();
                self.jump(dest)?;
            }
            JUMPI => {
                let (dest, cond) = (self.pop(), self.pop());
                if !cond.is_zero() {
                    self.jump(dest)?;
                }
            }
            PC => self.push(U256::from(pc)),
            MSIZE => self.push(U256::from(self.memory.len())),
            GAS => self.push(U256::from(self.gas.remaining)),
            JUMPDEST => {}
            TLOAD => {
                let key = self.pop();
                self.push(host.state.tload(&self.ctx.address, key));
            }
            TSTORE => {
                if self.ctx.is_static {
                    return Err(Halt::StaticStateChange);
                }
                let (key, value) = (self.pop(), self.pop());
                host.state.tstore(self.ctx.address, key, value);
            }
            MCOPY => {
                let (dest, src, len) = (self.pop(), self.pop(), self.pop());
                let (d, l) = mem_range(dest, len).ok_or(Halt::OutOfGas)?;
                let (s, _) = mem_range(src, len).ok_or(Halt::OutOfGas)?;
                self.expand(d.max(s), l)?;
                self.charge(copy_gas(l))?;
                self.memory.copy_within(s, d, l);
            }

            // ---- Push, dup, swap, log ----
            PUSH0 => self.push(U256::ZERO),
            PUSH1..=PUSH32 => {
                let n = (op - PUSH1 + 1) as usize;
                let code = self.code.bytes();
                let start = (pc + 1).min(code.len());
                let available = (code.len() - start).min(n);
                let mut word = [0u8; 32];
                word[32 - n..32 - n + available].copy_from_slice(&code[start..start + available]);
                self.push(U256::from_be_bytes(word));
                self.pc = pc + 1 + n;
            }
            DUP1..=DUP16 => self.stack.dup((op - DUP1 + 1) as usize),
            SWAP1..=SWAP16 => self.stack.swap((op - SWAP1 + 1) as usize),
            LOG0..=LOG4 => {
                if self.ctx.is_static {
                    return Err(Halt::StaticStateChange);
                }
                let n = (op - LOG0) as usize;
                let (offset, len) = (self.pop(), self.pop());
                let topics = (0..n).map(|_| self.pop().to_be_bytes::<32>()).collect();
                let (o, l) = self.mem(offset, len)?;
                self.charge(375 * n as u64 + 8 * l as u64)?;
                let data = self.memory.slice(o, l).to_vec();
                host.state.log(Log { address: self.ctx.address, topics, data });
            }

            // ---- System ----
            CREATE | CREATE2 => return self.create(op),
            CALL | CALLCODE | DELEGATECALL | STATICCALL => return self.call(op, host),
            RETURN | REVERT => {
                let (offset, len) = (self.pop(), self.pop());
                let (o, l) = self.mem(offset, len)?;
                let out = self.memory.slice(o, l).to_vec();
                let status = if op == RETURN { ExitStatus::Return } else { ExitStatus::Revert };
                return Ok(Control::Exit(status, out));
            }
            INVALID => return Err(Halt::InvalidOpcode(INVALID)),
            SELFDESTRUCT => {
                if self.ctx.is_static {
                    return Err(Halt::StaticStateChange);
                }
                let beneficiary = Address::from_word(self.pop());
                let mut cost = if host.state.warm_account(beneficiary) { 2600 } else { 0 };
                if !host.state.balance(&self.ctx.address).is_zero() && host.state.is_empty(&beneficiary) {
                    cost += 25_000;
                }
                self.charge(cost)?;
                host.state.selfdestruct(self.ctx.address, beneficiary);
                return Ok(Control::Exit(ExitStatus::SelfDestruct, Vec::new()));
            }
            _ => unreachable!("every opcode in the table is handled"),
        }
        Ok(Control::Continue)
    }

    fn jump(&mut self, dest: U256) -> Res {
        match usize::try_from(dest) {
            Ok(d) if self.code.is_jumpdest(d) => {
                self.pc = d;
                Ok(())
            }
            _ => Err(Halt::InvalidJump),
        }
    }

    /// `SSTORE` with the EIP-2200 / EIP-2929 / EIP-3529 gas and refund rules.
    fn sstore(&mut self, host: &mut Host<'_>) -> Res {
        if self.ctx.is_static {
            return Err(Halt::StaticStateChange);
        }
        let (key, new) = (self.pop(), self.pop());
        // EIP-2200 sentry: SSTORE never runs with 2300 gas or less (protects the call stipend).
        if self.gas.remaining <= 2300 {
            return Err(Halt::OutOfGas);
        }
        let address = self.ctx.address;
        let cold = host.state.warm_slot(address, key);
        let current = host.state.sload(&address, key);
        let original = host.state.original(&address, key);

        let mut cost = if cold { 2100 } else { 0 };
        let mut refund: i64 = 0;
        if current == new {
            cost += 100;
        } else if original == current {
            if original.is_zero() {
                cost += 20_000;
            } else {
                cost += 2_900;
                if new.is_zero() {
                    refund += 4_800;
                }
            }
        } else {
            cost += 100;
            if !original.is_zero() {
                if current.is_zero() {
                    refund -= 4_800;
                } else if new.is_zero() {
                    refund += 4_800;
                }
            }
            if original == new {
                refund += if original.is_zero() { 20_000 - 100 } else { 2_900 - 100 };
            }
        }
        self.charge(cost)?;
        host.state.add_refund(refund);
        host.state.sstore(address, key, new);
        Ok(())
    }

    fn create(&mut self, op: u8) -> Res<Control> {
        if self.ctx.is_static {
            return Err(Halt::StaticStateChange);
        }
        let (value, offset, len) = (self.pop(), self.pop(), self.pop());
        let salt = (op == CREATE2).then(|| self.pop());
        let (o, l) = self.mem(offset, len)?;
        if l > MAX_INITCODE_SIZE {
            return Err(Halt::InitcodeTooLarge);
        }
        let mut cost = 2 * words(l as u64); // EIP-3860 init code word cost
        if salt.is_some() {
            cost += 6 * words(l as u64); // hashing the init code for the CREATE2 address
        }
        self.charge(cost)?;
        let init_code = self.memory.slice(o, l).to_vec();
        // EIP-150: forward all but one 64th of the remaining gas.
        let gas_limit = self.gas.remaining - self.gas.remaining / 64;
        self.charge(gas_limit)?;
        let kind = if salt.is_some() { CallKind::Create2 } else { CallKind::Create };
        Ok(Control::Create(CreateRequest { kind, salt, value, init_code, gas_limit }))
    }

    fn call(&mut self, op: u8, host: &mut Host<'_>) -> Res<Control> {
        let requested = self.pop();
        let target = Address::from_word(self.pop());
        let value = if op == CALL || op == CALLCODE { self.pop() } else { U256::ZERO };
        let (args_offset, args_len, ret_offset, ret_len) = (self.pop(), self.pop(), self.pop(), self.pop());
        if op == CALL && self.ctx.is_static && !value.is_zero() {
            return Err(Halt::StaticStateChange);
        }
        let (ao, al) = mem_range(args_offset, args_len).ok_or(Halt::OutOfGas)?;
        let (ro, rl) = mem_range(ret_offset, ret_len).ok_or(Halt::OutOfGas)?;
        self.expand(ao, al)?;
        self.expand(ro, rl)?;
        self.access_account(host, target)?;
        if !value.is_zero() {
            let mut cost = 9_000;
            if op == CALL && host.state.is_empty(&target) {
                cost += 25_000;
            }
            self.charge(cost)?;
        }
        let available = self.gas.remaining - self.gas.remaining / 64;
        let mut gas_limit = u64::try_from(requested).unwrap_or(u64::MAX).min(available);
        self.charge(gas_limit)?;
        if !value.is_zero() {
            gas_limit += 2_300; // stipend, paid by the protocol rather than the caller
        }
        let kind = match op {
            CALL => CallKind::Call,
            CALLCODE => CallKind::CallCode,
            DELEGATECALL => CallKind::DelegateCall,
            _ => CallKind::StaticCall,
        };
        let input = self.memory.slice(ao, al).to_vec();
        Ok(Control::Call(CallRequest { kind, target, value, input, gas_limit, ret_offset: ro, ret_len: rl }))
    }
}
