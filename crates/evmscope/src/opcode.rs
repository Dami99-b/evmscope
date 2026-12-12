//! The Cancun opcode table: names, immediates, stack effects and static gas.

/// Static facts about one opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpInfo {
    pub name: &'static str,
    /// Bytes of immediate data that follow the opcode (only `PUSH1..PUSH32` have any).
    pub immediate: u8,
    /// Stack items consumed.
    pub inputs: u8,
    /// Stack items produced.
    pub outputs: u8,
    /// The constant part of the gas cost. Dynamic parts (memory, cold access, copies) are
    /// charged by the interpreter.
    pub gas: u16,
}

macro_rules! opcodes {
    ($($byte:literal $name:ident $inputs:literal $outputs:literal $gas:literal;)*) => {
        $(pub const $name: u8 = $byte;)*

        const fn base_table() -> [Option<OpInfo>; 256] {
            let mut t: [Option<OpInfo>; 256] = [None; 256];
            $(t[$byte] = Some(OpInfo { name: stringify!($name), immediate: 0, inputs: $inputs, outputs: $outputs, gas: $gas });)*
            t
        }
    };
}

opcodes! {
    0x00 STOP 0 0 0;
    0x01 ADD 2 1 3;
    0x02 MUL 2 1 5;
    0x03 SUB 2 1 3;
    0x04 DIV 2 1 5;
    0x05 SDIV 2 1 5;
    0x06 MOD 2 1 5;
    0x07 SMOD 2 1 5;
    0x08 ADDMOD 3 1 8;
    0x09 MULMOD 3 1 8;
    0x0a EXP 2 1 10;
    0x0b SIGNEXTEND 2 1 5;
    0x10 LT 2 1 3;
    0x11 GT 2 1 3;
    0x12 SLT 2 1 3;
    0x13 SGT 2 1 3;
    0x14 EQ 2 1 3;
    0x15 ISZERO 1 1 3;
    0x16 AND 2 1 3;
    0x17 OR 2 1 3;
    0x18 XOR 2 1 3;
    0x19 NOT 1 1 3;
    0x1a BYTE 2 1 3;
    0x1b SHL 2 1 3;
    0x1c SHR 2 1 3;
    0x1d SAR 2 1 3;
    0x20 KECCAK256 2 1 30;
    0x30 ADDRESS 0 1 2;
    0x31 BALANCE 1 1 0;
    0x32 ORIGIN 0 1 2;
    0x33 CALLER 0 1 2;
    0x34 CALLVALUE 0 1 2;
    0x35 CALLDATALOAD 1 1 3;
    0x36 CALLDATASIZE 0 1 2;
    0x37 CALLDATACOPY 3 0 3;
    0x38 CODESIZE 0 1 2;
    0x39 CODECOPY 3 0 3;
    0x3a GASPRICE 0 1 2;
    0x3b EXTCODESIZE 1 1 0;
    0x3c EXTCODECOPY 4 0 0;
    0x3d RETURNDATASIZE 0 1 2;
    0x3e RETURNDATACOPY 3 0 3;
    0x3f EXTCODEHASH 1 1 0;
    0x40 BLOCKHASH 1 1 20;
    0x41 COINBASE 0 1 2;
    0x42 TIMESTAMP 0 1 2;
    0x43 NUMBER 0 1 2;
    0x44 PREVRANDAO 0 1 2;
    0x45 GASLIMIT 0 1 2;
    0x46 CHAINID 0 1 2;
    0x47 SELFBALANCE 0 1 5;
    0x48 BASEFEE 0 1 2;
    0x49 BLOBHASH 1 1 3;
    0x4a BLOBBASEFEE 0 1 2;
    0x50 POP 1 0 2;
    0x51 MLOAD 1 1 3;
    0x52 MSTORE 2 0 3;
    0x53 MSTORE8 2 0 3;
    0x54 SLOAD 1 1 0;
    0x55 SSTORE 2 0 0;
    0x56 JUMP 1 0 8;
    0x57 JUMPI 2 0 10;
    0x58 PC 0 1 2;
    0x59 MSIZE 0 1 2;
    0x5a GAS 0 1 2;
    0x5b JUMPDEST 0 0 1;
    0x5c TLOAD 1 1 100;
    0x5d TSTORE 2 0 100;
    0x5e MCOPY 3 0 3;
    0x5f PUSH0 0 1 2;
    0xf0 CREATE 3 1 32000;
    0xf1 CALL 7 1 0;
    0xf2 CALLCODE 7 1 0;
    0xf3 RETURN 2 0 0;
    0xf4 DELEGATECALL 6 1 0;
    0xf5 CREATE2 4 1 32000;
    0xfa STATICCALL 6 1 0;
    0xfd REVERT 2 0 0;
    0xfe INVALID 0 0 0;
    0xff SELFDESTRUCT 1 0 5000;
}

pub const PUSH1: u8 = 0x60;
pub const PUSH32: u8 = 0x7f;
pub const DUP1: u8 = 0x80;
pub const DUP16: u8 = 0x8f;
pub const SWAP1: u8 = 0x90;
pub const SWAP16: u8 = 0x9f;
pub const LOG0: u8 = 0xa0;
pub const LOG4: u8 = 0xa4;

const PUSH_NAMES: [&str; 32] = [
    "PUSH1", "PUSH2", "PUSH3", "PUSH4", "PUSH5", "PUSH6", "PUSH7", "PUSH8", "PUSH9", "PUSH10", "PUSH11", "PUSH12",
    "PUSH13", "PUSH14", "PUSH15", "PUSH16", "PUSH17", "PUSH18", "PUSH19", "PUSH20", "PUSH21", "PUSH22", "PUSH23",
    "PUSH24", "PUSH25", "PUSH26", "PUSH27", "PUSH28", "PUSH29", "PUSH30", "PUSH31", "PUSH32",
];
const DUP_NAMES: [&str; 16] = [
    "DUP1", "DUP2", "DUP3", "DUP4", "DUP5", "DUP6", "DUP7", "DUP8", "DUP9", "DUP10", "DUP11", "DUP12", "DUP13",
    "DUP14", "DUP15", "DUP16",
];
const SWAP_NAMES: [&str; 16] = [
    "SWAP1", "SWAP2", "SWAP3", "SWAP4", "SWAP5", "SWAP6", "SWAP7", "SWAP8", "SWAP9", "SWAP10", "SWAP11", "SWAP12",
    "SWAP13", "SWAP14", "SWAP15", "SWAP16",
];
const LOG_NAMES: [&str; 5] = ["LOG0", "LOG1", "LOG2", "LOG3", "LOG4"];

const fn build_table() -> [Option<OpInfo>; 256] {
    let mut t = base_table();
    let mut i = 0;
    while i < 32 {
        t[PUSH1 as usize + i] =
            Some(OpInfo { name: PUSH_NAMES[i], immediate: (i + 1) as u8, inputs: 0, outputs: 1, gas: 3 });
        i += 1;
    }
    i = 0;
    while i < 16 {
        t[DUP1 as usize + i] =
            Some(OpInfo { name: DUP_NAMES[i], immediate: 0, inputs: (i + 1) as u8, outputs: (i + 2) as u8, gas: 3 });
        t[SWAP1 as usize + i] =
            Some(OpInfo { name: SWAP_NAMES[i], immediate: 0, inputs: (i + 2) as u8, outputs: (i + 2) as u8, gas: 3 });
        i += 1;
    }
    i = 0;
    while i < 5 {
        t[LOG0 as usize + i] =
            Some(OpInfo { name: LOG_NAMES[i], immediate: 0, inputs: (i + 2) as u8, outputs: 0, gas: 375 });
        i += 1;
    }
    t
}

/// Every defined opcode, indexed by its byte. Undefined bytes are `None`.
pub static OPCODES: [Option<OpInfo>; 256] = build_table();

/// Looks up an opcode by byte.
pub fn info(op: u8) -> Option<&'static OpInfo> {
    OPCODES[op as usize].as_ref()
}

/// The display name of a byte, including undefined ones.
pub fn name(op: u8) -> String {
    match info(op) {
        Some(i) => i.name.to_string(),
        None => format!("UNKNOWN(0x{op:02x})"),
    }
}

/// Looks up an opcode by mnemonic, case-insensitively. Accepts `SHA3` and `DIFFICULTY` as aliases.
pub fn from_name(name: &str) -> Option<u8> {
    let upper = name.to_ascii_uppercase();
    let upper = match upper.as_str() {
        "SHA3" => "KECCAK256",
        "DIFFICULTY" => "PREVRANDAO",
        other => other,
    };
    (0..=255u8).find(|&b| info(b).is_some_and(|i| i.name == upper))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_every_cancun_opcode() {
        assert_eq!(OPCODES.iter().filter(|o| o.is_some()).count(), 149);
        assert_eq!(info(0x7f).unwrap().name, "PUSH32");
        assert_eq!(info(0x7f).unwrap().immediate, 32);
        assert_eq!(info(0x9f).unwrap().inputs, 17);
        assert_eq!(info(0xa4).unwrap().inputs, 6);
        assert!(info(0x0c).is_none());
    }

    #[test]
    fn names_round_trip() {
        for b in 0..=255u8 {
            if let Some(i) = info(b) {
                assert_eq!(from_name(i.name), Some(b));
            }
        }
        assert_eq!(from_name("sha3"), Some(KECCAK256));
    }
}
