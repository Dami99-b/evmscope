//! A small two-pass assembler and a disassembler for EVM bytecode.
//!
//! ```text
//! ; comments start with ';', '#' or '//'
//!         PUSH 10            ; auto-sized push (PUSH0 for zero)
//! loop:                      ; a label marks the next byte offset
//!         JUMPDEST
//!         PUSH1 1
//!         SWAP1
//!         SUB
//!         DUP1
//!         PUSH @loop         ; label references assemble to PUSH2
//!         JUMPI
//!         PUSH4 selector("transfer(address,uint256)")
//!         PUSH32 keccak("Transfer(address,address,uint256)")
//!         PUSH @end - @loop  ; simple + / - arithmetic
//! end:
//!         .bytes 0xfe        ; raw bytes
//! ```

use std::collections::HashMap;
use std::fmt;

use serde::Serialize;

use crate::opcode::{self, PUSH1, PUSH32};
use crate::primitives::{U256, hex, keccak256};

/// An assembly error with the 1-based source line it occurred on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for AsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for AsmError {}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    LabelDef(String),
    LabelRef(String),
    Func(String, String),
    Plus,
    Minus,
}

fn err<T>(line: usize, message: impl Into<String>) -> Result<T, AsmError> {
    Err(AsmError { line, message: message.into() })
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$'
}

fn lex(src: &str) -> Result<Vec<(usize, Tok)>, AsmError> {
    let mut out = Vec::new();
    for (i, raw) in src.lines().enumerate() {
        let line = i + 1;
        let text = match raw.find([';', '#']) {
            Some(p) => &raw[..p],
            None => raw,
        };
        let text = match text.find("//") {
            Some(p) => &text[..p],
            None => text,
        };
        let chars: Vec<char> = text.chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            if c.is_whitespace() || c == ',' {
                j += 1;
            } else if c == '+' {
                out.push((line, Tok::Plus));
                j += 1;
            } else if c == '-' {
                out.push((line, Tok::Minus));
                j += 1;
            } else if c == '@' {
                let start = j + 1;
                j = start;
                while j < chars.len() && is_word_char(chars[j]) {
                    j += 1;
                }
                if j == start {
                    return err(line, "expected a label name after '@'");
                }
                out.push((line, Tok::LabelRef(chars[start..j].iter().collect())));
            } else if is_word_char(c) {
                let start = j;
                while j < chars.len() && is_word_char(chars[j]) {
                    j += 1;
                }
                let word: String = chars[start..j].iter().collect();
                if j < chars.len() && chars[j] == ':' {
                    out.push((line, Tok::LabelDef(word)));
                    j += 1;
                } else if j < chars.len() && chars[j] == '(' {
                    // The argument is usually a quoted signature that itself contains
                    // parentheses, e.g. selector("transfer(address,uint256)").
                    let open = j + 1;
                    let quote_start = chars[open..].iter().position(|c| !c.is_whitespace()).map(|p| p + open);
                    let (arg, after) = match quote_start {
                        Some(q) if chars[q] == '"' => match chars[q + 1..].iter().position(|&c| c == '"') {
                            Some(p) => (chars[q + 1..q + 1 + p].iter().collect::<String>(), q + 2 + p),
                            None => return err(line, "unterminated string"),
                        },
                        _ => (String::new(), open),
                    };
                    let close = chars[after..].iter().position(|&c| c == ')').map(|p| p + after);
                    let Some(close) = close else { return err(line, format!("missing ')' after {word}(")) };
                    let arg = if arg.is_empty() {
                        chars[open..close].iter().collect::<String>().trim().to_string()
                    } else {
                        arg
                    };
                    out.push((line, Tok::Func(word, arg)));
                    j = close + 1;
                } else {
                    out.push((line, Tok::Word(word)));
                }
            } else {
                return err(line, format!("unexpected character {c:?}"));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum Term {
    Const(U256),
    Label(String),
}

#[derive(Debug, Clone)]
struct Expr {
    terms: Vec<(bool, Term)>, // (negated, term)
}

impl Expr {
    fn constant(&self) -> Option<U256> {
        let mut acc = U256::ZERO;
        for (neg, t) in &self.terms {
            let Term::Const(v) = t else { return None };
            acc = if *neg { acc.checked_sub(*v)? } else { acc.checked_add(*v)? };
        }
        Some(acc)
    }

    fn eval(&self, labels: &HashMap<String, usize>, line: usize) -> Result<U256, AsmError> {
        let mut acc = U256::ZERO;
        for (neg, t) in &self.terms {
            let v = match t {
                Term::Const(v) => *v,
                Term::Label(name) => match labels.get(name) {
                    Some(&pc) => U256::from(pc),
                    None => return err(line, format!("undefined label @{name}")),
                },
            };
            let next = if *neg { acc.checked_sub(v) } else { acc.checked_add(v) };
            acc = match next {
                Some(n) => n,
                None => return err(line, "expression overflows or goes below zero"),
            };
        }
        Ok(acc)
    }
}

#[derive(Debug)]
enum Item {
    Label(String),
    Op(u8),
    Push { size: Option<usize>, expr: Expr },
    Raw(Vec<u8>),
}

fn parse_number(s: &str, line: usize) -> Result<U256, AsmError> {
    let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        U256::from_str_radix(&h.replace('_', ""), 16)
    } else {
        U256::from_str_radix(&s.replace('_', ""), 10)
    };
    parsed.or_else(|_| err(line, format!("invalid number {s:?}")))
}

fn parse_term(tok: Option<&(usize, Tok)>, line: usize) -> Result<Term, AsmError> {
    match tok {
        Some((_, Tok::Word(w))) if w.starts_with(|c: char| c.is_ascii_digit()) => {
            Ok(Term::Const(parse_number(w, line)?))
        }
        Some((_, Tok::LabelRef(name))) => Ok(Term::Label(name.clone())),
        Some((_, Tok::Func(name, arg))) => match name.to_ascii_lowercase().as_str() {
            "selector" | "sig" => Ok(Term::Const(U256::from_be_slice(&keccak256(arg.as_bytes())[..4]))),
            "keccak" | "keccak256" | "topic" => Ok(Term::Const(U256::from_be_bytes(keccak256(arg.as_bytes())))),
            _ => err(line, format!("unknown function {name}(); use selector() or keccak()")),
        },
        _ => err(line, "PUSH needs a value: a number, @label, selector(\"...\") or keccak(\"...\")"),
    }
}

fn parse(tokens: &[(usize, Tok)]) -> Result<Vec<(usize, Item)>, AsmError> {
    let mut items = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let (line, tok) = &tokens[i];
        let line = *line;
        i += 1;
        match tok {
            Tok::LabelDef(name) => items.push((line, Item::Label(name.clone()))),
            Tok::Word(word) => {
                let upper = word.to_ascii_uppercase();
                if upper == ".BYTES" || upper == "DATA" {
                    match tokens.get(i) {
                        Some((_, Tok::Word(h))) => {
                            let bytes = hex::decode(h).or_else(|e| err(line, format!("bad hex in {word}: {e}")))?;
                            items.push((line, Item::Raw(bytes)));
                            i += 1;
                        }
                        _ => return err(line, format!("{word} needs hex bytes, e.g. {word} 0xfe")),
                    }
                    continue;
                }
                let size = if upper == "PUSH" {
                    Some(None)
                } else if let Some(n) = upper.strip_prefix("PUSH").and_then(|n| n.parse::<usize>().ok()) {
                    if n == 0 {
                        None
                    } else if n <= 32 {
                        Some(Some(n))
                    } else {
                        return err(line, format!("{word} does not exist"));
                    }
                } else {
                    None
                };
                if let Some(size) = size {
                    let mut terms = vec![(false, parse_term(tokens.get(i), line)?)];
                    i += 1;
                    while let Some((_, op @ (Tok::Plus | Tok::Minus))) = tokens.get(i) {
                        let neg = *op == Tok::Minus;
                        terms.push((neg, parse_term(tokens.get(i + 1), line)?));
                        i += 2;
                    }
                    items.push((line, Item::Push { size, expr: Expr { terms } }));
                } else {
                    match opcode::from_name(word) {
                        Some(op) => items.push((line, Item::Op(op))),
                        None if word.starts_with(|c: char| c.is_ascii_digit()) => {
                            return err(line, format!("value {word} needs a PUSH before it"));
                        }
                        None => return err(line, format!("unknown instruction {word}")),
                    }
                }
            }
            Tok::LabelRef(name) => return err(line, format!("@{name} needs a PUSH before it")),
            Tok::Func(name, _) => return err(line, format!("{name}() needs a PUSH before it")),
            Tok::Plus | Tok::Minus => return err(line, "unexpected + or -"),
        }
    }
    Ok(items)
}

fn min_bytes(v: U256) -> usize {
    v.bit_len().div_ceil(8)
}

/// Assembles source text into bytecode.
pub fn assemble(src: &str) -> Result<Vec<u8>, AsmError> {
    let items = parse(&lex(src)?)?;

    // Pass 1: fix every item's size and record label offsets.
    let mut labels = HashMap::new();
    let mut sizes = Vec::with_capacity(items.len());
    let mut pc = 0usize;
    for (line, item) in &items {
        let size = match item {
            Item::Label(name) => {
                if labels.insert(name.clone(), pc).is_some() {
                    return err(*line, format!("label {name} is defined twice"));
                }
                0
            }
            Item::Op(_) => 1,
            Item::Raw(bytes) => bytes.len(),
            Item::Push { size: Some(n), .. } => 1 + n,
            Item::Push { size: None, expr } => match expr.constant() {
                Some(v) => 1 + min_bytes(v),
                None => 3, // label arithmetic: PUSH2 covers any contract up to 64 KiB
            },
        };
        sizes.push(size);
        pc += size;
    }

    // Pass 2: emit bytes now that every label is known.
    let mut out = Vec::with_capacity(pc);
    for ((line, item), size) in items.iter().zip(sizes) {
        match item {
            Item::Label(_) => {}
            Item::Op(op) => out.push(*op),
            Item::Raw(bytes) => out.extend_from_slice(bytes),
            Item::Push { expr, .. } => {
                let value = expr.eval(&labels, *line)?;
                let n = size - 1;
                if min_bytes(value) > n {
                    return err(*line, format!("value 0x{value:x} does not fit in PUSH{n}"));
                }
                if n == 0 {
                    out.push(opcode::PUSH0);
                } else {
                    out.push(PUSH1 + (n as u8 - 1));
                    out.extend_from_slice(&value.to_be_bytes::<32>()[32 - n..]);
                }
            }
        }
    }
    Ok(out)
}

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instruction {
    pub pc: usize,
    pub op: u8,
    pub name: String,
    /// Push data, as hex. Shorter than the opcode says if the code ends mid-push.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub immediate: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Decodes bytecode into instructions.
pub fn disassemble(code: &[u8]) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        let mut ins = Instruction { pc, op, name: opcode::name(op), immediate: None, truncated: false };
        if (PUSH1..=PUSH32).contains(&op) {
            let n = (op - PUSH1 + 1) as usize;
            let end = (pc + 1 + n).min(code.len());
            ins.immediate = Some(hex::encode_prefixed(&code[pc + 1..end]));
            ins.truncated = end - (pc + 1) < n;
            pc += n;
        }
        out.push(ins);
        pc += 1;
    }
    out
}

/// A human-readable listing: offset, mnemonic and push data.
pub fn listing(code: &[u8]) -> String {
    disassemble(code)
        .iter()
        .map(|i| match &i.immediate {
            Some(imm) => format!("{:04x}  {} {}{}\n", i.pc, i.name, imm, if i.truncated { " (truncated)" } else { "" }),
            None => format!("{:04x}  {}\n", i.pc, i.name),
        })
        .collect()
}

/// Source text that assembles back to exactly `code` (undefined bytes and truncated pushes
/// become `.bytes`).
pub fn to_source(code: &[u8]) -> String {
    let mut out = String::new();
    for ins in disassemble(code) {
        let line = if ins.truncated || opcode::info(ins.op).is_none() {
            let end = (ins.pc + 1 + ins.immediate.as_ref().map_or(0, |h| (h.len() - 2) / 2)).min(code.len());
            format!(".bytes {}", hex::encode_prefixed(&code[ins.pc..end]))
        } else {
            match ins.immediate {
                Some(imm) => format!("{} {}", ins.name, imm),
                None => ins.name,
            }
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_labels_and_auto_pushes() {
        let code = assemble("PUSH 0 PUSH 255 PUSH 256 start: JUMPDEST PUSH @start JUMP").unwrap();
        assert_eq!(hex::encode(&code), "5f60ff6101005b61000656");
    }

    #[test]
    fn label_arithmetic_and_functions() {
        let code = assemble("PUSH @b - @a\n a: STOP STOP b:\n PUSH4 selector(\"transfer(address,uint256)\")").unwrap();
        assert_eq!(hex::encode(&code), "610002000063a9059cbb");
    }

    #[test]
    fn errors_point_at_the_line() {
        let e = assemble("PUSH1 1\nFROB").unwrap_err();
        assert_eq!(e.to_string(), "line 2: unknown instruction FROB");
        assert_eq!(assemble("PUSH1 256").unwrap_err().line, 1);
        assert!(assemble("PUSH @nowhere").unwrap_err().message.contains("undefined label"));
        assert!(assemble("x: x:").unwrap_err().message.contains("twice"));
    }

    #[test]
    fn disassembles_truncated_push() {
        let ins = disassemble(&[0x60, 0x01, 0x61, 0xff]);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[1].name, "PUSH2");
        assert!(ins[1].truncated);
        assert_eq!(listing(&[0x60, 0x2a]), "0000  PUSH1 0x2a\n");
    }

    #[test]
    fn to_source_round_trips_odd_bytes() {
        let code = vec![0x0c, 0x60, 0x01, 0xfe, 0x62, 0xaa];
        assert_eq!(assemble(&to_source(&code)).unwrap(), code);
    }
}
