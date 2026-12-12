//! # evmscope
//!
//! An Ethereum Virtual Machine written from scratch, following the Cancun rules, and built
//! to be watched: every instruction can be traced, recorded and replayed.
//!
//! ```
//! use evmscope::{Address, Evm, Transaction, U256, asm};
//!
//! // 2 + 3, stored in memory and returned.
//! let code = asm::assemble("PUSH 2 PUSH 3 ADD PUSH0 MSTORE PUSH 32 PUSH0 RETURN").unwrap();
//! let contract = Address::from_low_u64(0xc0de);
//!
//! let mut evm = Evm::default();
//! evm.state.deploy(contract, code);
//! let result = evm.transact(&Transaction { to: Some(contract), ..Default::default() }).unwrap();
//!
//! assert!(result.is_success());
//! assert_eq!(U256::from_be_slice(&result.output), U256::from(5));
//! ```
//!
//! The crate is organised the way the protocol is:
//!
//! * [`interpreter`]: one call frame: stack, memory, gas and the instruction set.
//! * [`evm`]: transactions and the frame loop: calls, creates, value transfers, refunds.
//! * [`state`]: the world state, with a journal so any frame can be rolled back.
//! * [`precompiles`], [`tracer`], [`debugger`] and [`asm`] build on top.

pub mod asm;
pub mod bytecode;
pub mod debugger;
pub mod env;
pub mod evm;
pub mod interpreter;
pub mod machine;
pub mod opcode;
pub mod precompiles;
pub mod primitives;
pub mod state;
pub mod tracer;

pub use bytecode::Bytecode;
pub use env::{BlockEnv, Transaction, create_address, create2_address};
pub use evm::{Evm, TxError, TxResult};
pub use interpreter::{CallKind, ExitStatus, Halt, Interpreter};
pub use primitives::{Address, B256, U256, hex, keccak256};
pub use state::{Account, Log, State};
pub use tracer::{Eip3155Tracer, FrameResult, FrameStart, NoopTracer, Tracer};
