//! `evmscope`: run, trace, assemble and disassemble EVM bytecode from the command line.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use evmscope::{Address, Eip3155Tracer, Evm, ExitStatus, Transaction, U256, asm, hex};

#[derive(Parser)]
#[command(name = "evmscope", version, about = "An EVM (Cancun) you can run, trace and take apart")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run bytecode as a contract and print the result.
    Run {
        /// Hex bytecode, or a path to a file of hex or assembly (`-` reads stdin).
        code: String,
        /// Treat the input as assembly source instead of hex.
        #[arg(long)]
        asm: bool,
        /// Run the code as init code in a contract-creation transaction.
        #[arg(long)]
        create: bool,
        /// Calldata, as hex.
        #[arg(long, default_value = "0x")]
        input: String,
        /// Wei sent with the call.
        #[arg(long, default_value = "0")]
        value: String,
        /// Gas limit of the transaction.
        #[arg(long, default_value_t = 1_000_000)]
        gas: u64,
        /// Print an EIP-3155 JSON trace line for every instruction.
        #[arg(long)]
        trace: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Assemble source into hex bytecode.
    Asm {
        /// Path to an assembly file (`-` reads stdin).
        file: String,
    },
    /// Disassemble hex bytecode into a listing.
    Disasm {
        /// Hex bytecode or a path to a file containing it (`-` reads stdin).
        code: String,
    },
}

/// The address `run` deploys the code at, and the account that calls it.
const CONTRACT: u64 = 0xc0de;
const CALLER: u64 = 0xca11e5;

fn read_input(arg: &str) -> Result<String> {
    if arg == "-" {
        let mut s = String::new();
        io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    let path = PathBuf::from(arg);
    if path.is_file() {
        return std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()));
    }
    Ok(arg.to_string())
}

fn parse_code(arg: &str, is_asm: bool) -> Result<Vec<u8>> {
    let text = read_input(arg)?;
    if is_asm {
        return asm::assemble(&text).map_err(|e| anyhow::anyhow!("{e}"));
    }
    hex::decode(&text).map_err(|e| anyhow::anyhow!("invalid hex bytecode ({e}); pass --asm for assembly"))
}

fn parse_u256(s: &str) -> Result<U256> {
    let parsed = match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(s, 10),
    };
    parsed.map_err(|_| anyhow::anyhow!("invalid number {s:?}"))
}

#[allow(clippy::too_many_arguments)]
fn run(code: Vec<u8>, create: bool, input: &str, value: &str, gas: u64, trace: bool, json: bool) -> Result<bool> {
    let caller = Address::from_low_u64(CALLER);
    let contract = Address::from_low_u64(CONTRACT);
    let mut evm = Evm::default();
    evm.state.fund(caller, U256::from(10u128.pow(24)));
    let mut tx = Transaction { caller, value: parse_u256(value)?, gas_limit: gas, ..Default::default() };
    if create {
        tx.data = code;
    } else {
        evm.state.deploy(contract, code);
        tx.to = Some(contract);
        tx.data = hex::decode(input).map_err(|e| anyhow::anyhow!("invalid --input: {e}"))?;
    }

    let stdout = io::stdout();
    let result = if trace {
        let mut tracer = Eip3155Tracer::new(stdout.lock());
        evm.transact_with(&tx, &mut tracer)
    } else {
        evm.transact(&tx)
    };
    let result = match result {
        Ok(r) => r,
        Err(e) => bail!("transaction rejected: {e}"),
    };
    let target = result.created.unwrap_or(contract);
    let storage: Vec<(String, String)> = evm
        .state
        .account(&target)
        .map(|a| a.storage.iter().map(|(k, v)| (format!("{k:#x}"), format!("{v:#x}"))).collect())
        .unwrap_or_default();

    let mut out = stdout.lock();
    if trace {
        // EIP-3155 summary line.
        let summary = serde_json::json!({
            "output": hex::encode(&result.output),
            "gasUsed": format!("{:#x}", result.gas_used),
            "pass": result.is_success(),
        });
        writeln!(out, "{summary}")?;
    } else if json {
        let mut v = serde_json::to_value(&result)?;
        v["storage"] = serde_json::to_value(&storage)?;
        writeln!(out, "{}", serde_json::to_string_pretty(&v)?)?;
    } else {
        let status = match result.status {
            ExitStatus::Halt(h) => format!("halted: {h}"),
            other => format!("{other:?}").to_lowercase(),
        };
        writeln!(out, "status    {status}")?;
        writeln!(out, "gas used  {} (refunded {})", result.gas_used, result.gas_refunded)?;
        if let Some(a) = result.created {
            writeln!(out, "created   {}", a.to_checksum())?;
        }
        writeln!(out, "output    {}", hex::encode_prefixed(&result.output))?;
        for (i, log) in result.logs.iter().enumerate() {
            let topics: Vec<String> = log.topics.iter().map(|t| hex::encode_prefixed(t)).collect();
            writeln!(out, "log {i}     topics [{}] data {}", topics.join(", "), hex::encode_prefixed(&log.data))?;
        }
        for (k, v) in &storage {
            writeln!(out, "storage   {k} = {v}")?;
        }
    }
    Ok(result.is_success())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Run { code, asm, create, input, value, gas, trace, json } => {
            let code = parse_code(&code, asm)?;
            if !run(code, create, &input, &value, gas, trace, json)? {
                std::process::exit(1);
            }
        }
        Command::Asm { file } => {
            let src = read_input(&file)?;
            let code = asm::assemble(&src).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{}", hex::encode_prefixed(&code));
        }
        Command::Disasm { code } => {
            let code = parse_code(&code, false)?;
            print!("{}", asm::listing(&code));
        }
    }
    Ok(())
}
