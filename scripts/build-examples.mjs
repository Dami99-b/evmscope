// Builds web/examples.js from examples/*.easm, contracts/*.sol and the compiled fixtures.
//
//   node scripts/build-examples.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const fixtures = JSON.parse(read("crates/evmscope/tests/fixtures/contracts.json")).contracts;

const word = (n) => BigInt(n).toString(16).padStart(64, "0");
const addressWord = (hex) => hex.replace(/^0x/, "").padStart(64, "0");
const ALICE = "0x00000000000000000000000000000000000a11ce";
const BOB = "0x0000000000000000000000000000000000000b0b";
const ETHER = 10n ** 18n;

function call(contract, signature, ...args) {
  const selector = fixtures[contract].methods[signature];
  if (!selector) throw new Error(`${contract} has no ${signature}`);
  return "0x" + selector + args.join("");
}

const deploy = (contract, ...args) => fixtures[contract].bytecode + args.join("");

const examples = [
  {
    id: "add",
    title: "Add two numbers",
    blurb: "Eight instructions: push, add, store to memory, return.",
    kind: "asm",
    source: read("examples/add.easm"),
    calldata: "0x",
    value: "0",
    gas: 100000,
  },
  {
    id: "sum",
    title: "Loop: sum 1 to n",
    blurb: "Jumps, a loop counter on the stack, and n read from calldata.",
    kind: "asm",
    source: read("examples/sum.easm"),
    calldata: "0x" + word(10),
    value: "0",
    gas: 100000,
  },
  {
    id: "counter",
    title: "Counter with an event",
    blurb: "Cold storage write, the refund rules and a LOG1 event.",
    kind: "asm",
    source: read("examples/counter.easm"),
    calldata: "0x",
    value: "3",
    gas: 100000,
  },
  {
    id: "erc20",
    title: "OpenZeppelin ERC-20",
    blurb: "Deploy a real ERC-20, transfer tokens, then fail a transfer with a custom error.",
    kind: "scenario",
    sourceName: "contracts/ScopeToken.sol",
    source: read("contracts/ScopeToken.sol"),
    txs: [
      { label: "deploy ScopeToken(1,000,000 SCOPE)", data: deploy("ScopeToken", word(1_000_000n * ETHER)), gas: 2000000 },
      { label: "transfer(alice, 1,000)", to: "$0", data: call("ScopeToken", "transfer(address,uint256)", addressWord(ALICE), word(1000)), gas: 100000 },
      { label: "alice: transfer(bob, too much)", from: ALICE, to: "$0", data: call("ScopeToken", "transfer(address,uint256)", addressWord(BOB), word(10n ** 30n)), gas: 100000 },
    ],
  },
  {
    id: "vault",
    title: "Reentrancy blocked by transient storage",
    blurb: "A vault locks itself with TSTORE; an attacker's re-entry reverts and is caught.",
    kind: "scenario",
    sourceName: "contracts/Vault.sol",
    source: read("contracts/Vault.sol"),
    txs: [
      { label: "deploy Vault", data: deploy("Vault"), gas: 1000000 },
      { label: "deploy Attacker(vault)", data: deploy("Attacker", "{$0}"), gas: 1000000 },
      { label: "deposit 5 ETH", to: "$0", value: (5n * ETHER).toString(), data: call("Vault", "deposit()"), gas: 100000 },
      { label: "attacker: attack() with 1 ETH", to: "$1", value: ETHER.toString(), data: call("Attacker", "attack()"), gas: 300000 },
    ],
  },
  {
    id: "factory",
    title: "CREATE2 factory",
    blurb: "Predict an address, deploy to it with CREATE2, then collide on purpose.",
    kind: "scenario",
    sourceName: "contracts/Factory.sol",
    source: read("contracts/Factory.sol"),
    txs: [
      { label: "deploy Factory", data: deploy("Factory"), gas: 1000000 },
      { label: "predict(7, salt)", to: "$0", data: call("Factory", "predict(uint256,bytes32)", word(7), word(0x5a17)), gas: 100000 },
      { label: "deploy(7, salt)", to: "$0", data: call("Factory", "deploy(uint256,bytes32)", word(7), word(0x5a17)), gas: 300000 },
      { label: "tryDeploy(7, salt): collides", to: "$0", data: call("Factory", "tryDeploy(uint256,bytes32)", word(7), word(0x5a17)), gas: 300000 },
    ],
  },
  {
    id: "crypto",
    title: "Cryptography precompiles",
    blurb: "A BN254 pairing check (the core of zk-proof verifiers), modexp and BLAKE2, called from Solidity.",
    kind: "scenario",
    sourceName: "contracts/Precompiles.sol",
    source: read("contracts/Precompiles.sol"),
    txs: [
      { label: "deploy PrecompileDemo", data: deploy("PrecompileDemo"), gas: 1000000 },
      { label: "pairingCheck()", to: "$0", data: call("PrecompileDemo", "pairingCheck()"), gas: 300000 },
      { label: "fermat(): 3^(p-1) mod p", to: "$0", data: call("PrecompileDemo", "fermat()"), gas: 100000 },
      { label: "blake2Abc()", to: "$0", data: call("PrecompileDemo", "blake2Abc()"), gas: 100000 },
    ],
  },
  {
    id: "sort",
    title: "Insertion sort in Solidity",
    blurb: "A compute-heavy loop over a memory array, thousands of instructions long.",
    kind: "scenario",
    sourceName: "contracts/Sorter.sol",
    source: read("contracts/Sorter.sol"),
    txs: [
      { label: "deploy Sorter", data: deploy("Sorter"), gas: 1000000 },
      {
        label: "sort(12 numbers)",
        to: "$0",
        data: call("Sorter", "sort(uint256[])", word(32), word(12), ...[42, 7, 99, 1, 63, 18, 77, 5, 30, 88, 12, 54].map(word)),
        gas: 300000,
      },
    ],
  },
];

const banner = "// Generated by scripts/build-examples.mjs. Do not edit by hand.\n";
writeFileSync(join(root, "web/examples.js"), banner + "export const EXAMPLES = " + JSON.stringify(examples, null, 1) + ";\n");
console.log(`wrote ${examples.length} examples`);
