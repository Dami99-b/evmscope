//! WebAssembly bindings behind the evmscope browser debugger.
//!
//! The JavaScript side builds a JSON request (accounts and transactions), creates a
//! [`Debugger`], then asks for the summary, the per-step series that draw the timeline,
//! and the details of whichever step is selected.

pub mod session;

use evmscope::{asm, hex};
use wasm_bindgen::prelude::*;

pub use session::{Request, Session};

/// Assembles source text. Errors read like `line 3: unknown instruction FOO`.
#[wasm_bindgen]
pub fn assemble(source: &str) -> Result<String, JsError> {
    asm::assemble(source).map(|code| hex::encode_prefixed(&code)).map_err(|e| JsError::new(&e.to_string()))
}

/// Disassembles hex bytecode into editable assembly source.
#[wasm_bindgen]
pub fn disassemble(code: &str) -> Result<String, JsError> {
    let bytes = hex::decode(code).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(asm::to_source(&bytes))
}

/// `keccak256` of a UTF-8 string, as hex (for function selectors and event topics).
#[wasm_bindgen]
pub fn keccak(text: &str) -> String {
    hex::encode_prefixed(&evmscope::keccak256(text.as_bytes()))
}

/// A recorded run.
#[wasm_bindgen]
pub struct Debugger {
    session: Session,
}

#[wasm_bindgen]
impl Debugger {
    /// Runs the transactions described by `request` (JSON) and records every step.
    #[wasm_bindgen(constructor)]
    pub fn new(request: &str) -> Result<Debugger, JsError> {
        let req: Request = serde_json::from_str(request).map_err(|e| JsError::new(&format!("bad request: {e}")))?;
        let session = Session::run(req).map_err(|e| JsError::new(&e))?;
        Ok(Debugger { session })
    }

    #[wasm_bindgen(js_name = stepCount)]
    pub fn step_count(&self) -> usize {
        self.session.step_count()
    }

    /// Transactions, frames, logs and disassembled code, as JSON.
    pub fn summary(&self) -> String {
        self.session.summary().to_string()
    }

    /// Gas used so far before each step.
    #[wasm_bindgen(js_name = gasSeries)]
    pub fn gas_series(&self) -> Vec<f64> {
        self.session.gas_used_series()
    }

    /// Opcode byte of each step.
    #[wasm_bindgen(js_name = opSeries)]
    pub fn op_series(&self) -> Vec<u8> {
        self.session.op_series()
    }

    /// Program counter of each step.
    #[wasm_bindgen(js_name = pcSeries)]
    pub fn pc_series(&self) -> Vec<u32> {
        self.session.pc_series()
    }

    /// Which code (index into the summary's `codes`) each step runs.
    #[wasm_bindgen(js_name = codeSeries)]
    pub fn code_series(&self) -> Vec<u32> {
        self.session.code_series()
    }

    /// Call depth of each step.
    #[wasm_bindgen(js_name = depthSeries)]
    pub fn depth_series(&self) -> Vec<u8> {
        self.session.depth_series()
    }

    /// Stack, memory, storage and an explanation for one step, as JSON.
    pub fn step(&self, index: usize) -> String {
        self.session.step(index).map(|v| v.to_string()).unwrap_or_else(|| "null".into())
    }
}
