use std::process::Command;

fn evmscope(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_evmscope"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("binary runs");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn runs_assembly_files() {
    let (ok, out) = evmscope(&["run", "--asm", "examples/sum.easm"]);
    assert!(ok);
    assert!(out.contains("status    return"), "{out}");
    assert!(out.ends_with("0037\n"), "1 + 2 + ... + 10 = 55: {out}");
}

#[test]
fn prints_eip3155_traces() {
    let (ok, out) = evmscope(&["run", "0x600160020160005260206000f3", "--trace"]);
    assert!(ok);
    let lines: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines[2]["opName"], "ADD");
    assert_eq!(lines[2]["stack"], serde_json::json!(["0x1", "0x2"]));
    assert_eq!(lines.last().unwrap()["pass"], true);
}

#[test]
fn failed_execution_exits_non_zero() {
    let (ok, out) = evmscope(&["run", "0x60fe56"]);
    assert!(!ok);
    assert!(out.contains("jump to an invalid destination"));
}

#[test]
fn assembles_and_disassembles() {
    let (_, hex) = evmscope(&["asm", "examples/add.easm"]);
    assert_eq!(hex.trim(), "0x60026003015f5260205ff3");
    let (_, listing) = evmscope(&["disasm", hex.trim()]);
    assert!(listing.starts_with("0000  PUSH1 0x02\n0002  PUSH1 0x03\n0004  ADD\n"));
}
