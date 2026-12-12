// Compiles contracts/*.sol with solc (EVM version "cancun") and writes the bytecode and
// function selectors to crates/evmscope/tests/fixtures/contracts.json.
//
//   cd scripts && npm install && npm run compile
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const solc = require("solc");
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const contractsDir = join(root, "contracts");

const sources = {};
for (const file of readdirSync(contractsDir).filter((f) => f.endsWith(".sol"))) {
  sources[file] = { content: readFileSync(join(contractsDir, file), "utf8") };
}

function findImports(path) {
  try {
    return { contents: readFileSync(require.resolve(path), "utf8") };
  } catch {
    return { error: `not found: ${path}` };
  }
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    evmVersion: "cancun",
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["evm.bytecode.object", "evm.deployedBytecode.object", "evm.methodIdentifiers"] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input), { import: findImports }));
const errors = (output.errors ?? []).filter((e) => e.severity === "error");
if (errors.length) {
  for (const e of errors) console.error(e.formattedMessage);
  process.exit(1);
}

const fixtures = { compiler: solc.version(), evmVersion: "cancun", contracts: {} };
for (const [file, contracts] of Object.entries(output.contracts)) {
  if (!sources[file]) continue; // skip library sources
  for (const [name, c] of Object.entries(contracts)) {
    fixtures.contracts[name] = {
      source: `contracts/${file}`,
      bytecode: "0x" + c.evm.bytecode.object,
      deployedBytecode: "0x" + c.evm.deployedBytecode.object,
      methods: c.evm.methodIdentifiers,
    };
  }
}
const out = join(root, "crates/evmscope/tests/fixtures/contracts.json");
writeFileSync(out, JSON.stringify(fixtures, null, 2) + "\n");
console.log(`wrote ${Object.keys(fixtures.contracts).length} contracts to ${out}`);
