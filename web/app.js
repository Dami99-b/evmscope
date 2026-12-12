// evmscope browser debugger: runs the Rust EVM (compiled to WebAssembly), then lets you
// scrub through the recorded execution.
import init, { Debugger, assemble, keccak } from "./pkg/evmscope_wasm.js";
import { EXAMPLES } from "./examples.js";

const $ = (id) => document.getElementById(id);
const CONTRACT = "0x000000000000000000000000000000000000c0de";
const SSTORE = 0x55;
const isCall = (op) => op === 0xf0 || op === 0xf1 || op === 0xf2 || op === 0xf4 || op === 0xf5 || op === 0xfa;
const isLog = (op) => op >= 0xa0 && op <= 0xa4;
const fmt = new Intl.NumberFormat("en-US");
const css = getComputedStyle(document.documentElement);
const color = (name) => css.getPropertyValue(name).trim();

const NAMES = new Map([
  ["0x0000000000000000000000000000000000ca11e5", "you"],
  ["0x00000000000000000000000000000000000a11ce", "alice"],
  ["0x0000000000000000000000000000000000000b0b", "bob"],
  [CONTRACT, "contract"],
]);
const EVENTS = ["Transfer(address,address,uint256)", "Approval(address,address,uint256)", "Deposit(address,uint256)",
  "Withdraw(address,uint256)", "Deployed(address,uint256)", "Incremented(uint256)"];
const ERRORS = ["Error(string)", "Panic(uint256)", "ERC20InsufficientBalance(address,uint256,uint256)",
  "ERC20InsufficientAllowance(address,uint256,uint256)", "InsufficientBalance(uint256,uint256)", "Reentrancy()"];
const topicNames = new Map();
const errorNames = new Map();

const app = {
  example: null,
  dbg: null,
  summary: null,
  total: 0,
  step: 0,
  view: [0, 1],
  cache: new Map(),
  listingCode: -1,
  rows: new Map(),
  executed: [],
  faults: new Set(),
  base: null,
};

// ---------------------------------------------------------------- helpers

function short(addr) {
  if (!addr) return "";
  const name = NAMES.get(addr.toLowerCase());
  if (name) return name;
  return addr.slice(0, 6) + "…" + addr.slice(-4);
}

function wei(hexValue) {
  const v = BigInt(hexValue);
  if (v === 0n) return "0";
  if (v >= 10n ** 15n) {
    const eth = Number(v / 10n ** 14n) / 10_000;
    return `${fmt.format(eth)} ETH`;
  }
  return `${fmt.format(v)} wei`;
}

function hexValue(h) {
  const v = BigInt(h);
  return v < 2n ** 53n && v > 9n ? `${h} <small>(${fmt.format(Number(v))})</small>` : h;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) node.append(c);
  return node;
}

/** Names a revert reason: Error(string), Panic(code) or a known custom error. */
function decodeRevert(output) {
  if (!output || output.length < 10) return "";
  const selector = output.slice(0, 10);
  const sig = errorNames.get(selector);
  if (!sig) return `error ${selector}`;
  const body = output.slice(10);
  if (sig === "Error(string)" && body.length >= 128) {
    const len = parseInt(body.slice(64, 128), 16);
    const bytes = body.slice(128, 128 + len * 2).match(/../g) ?? [];
    return `"${new TextDecoder().decode(new Uint8Array(bytes.map((b) => parseInt(b, 16))))}"`;
  }
  if (sig === "Panic(uint256)") return `Panic(0x${BigInt("0x" + body.slice(0, 64)).toString(16)})`;
  return sig.replace(/\(.*\)/, "(…)");
}

// ---------------------------------------------------------------- setup

async function main() {
  try {
    await init();
  } catch (e) {
    $("ex-text").textContent = `Could not load the WebAssembly module: ${e.message}`;
    return;
  }
  for (const sig of EVENTS) topicNames.set(keccak(sig), sig.slice(0, sig.indexOf("(")));
  for (const sig of ERRORS) errorNames.set(keccak(sig).slice(0, 10), sig);

  const select = $("example");
  const groups = { asm: el("optgroup", { label: "Write assembly" }), scenario: el("optgroup", { label: "Solidity contracts" }) };
  for (const ex of EXAMPLES) groups[ex.kind].append(el("option", { value: ex.id }, ex.title));
  select.append(groups.asm, groups.scenario);
  select.addEventListener("change", () => {
    loadExample(EXAMPLES.find((e) => e.id === select.value));
    run();
  });

  bindControls();
  const wanted = EXAMPLES.find((e) => e.id === new URLSearchParams(location.search).get("example"));
  loadExample(wanted ?? EXAMPLES[0]);
  run();
}

function loadExample(ex) {
  app.example = ex;
  $("example").value = ex.id;
  $("blurb").textContent = ex.blurb;
  const asm = ex.kind === "asm";
  $("asm-editor").hidden = !asm;
  $("sol-viewer").hidden = asm;
  if (asm) {
    $("source").value = ex.source;
    $("calldata").value = ex.calldata;
    $("value").value = ex.value;
    $("gas").value = ex.gas;
  } else {
    $("sol-name").textContent = ex.sourceName;
    $("sol-source").textContent = ex.source;
  }
}

function buildRequest() {
  const ex = app.example;
  if (ex.kind !== "asm") return { txs: ex.txs };
  const text = $("source").value.trim();
  const code = /^0x[0-9a-fA-F\s_]*$/.test(text) ? text.replace(/[\s_]/g, "") : assemble($("source").value);
  return {
    accounts: [{ address: CONTRACT, code }],
    txs: [{
      to: CONTRACT,
      data: $("calldata").value.trim() || "0x",
      value: $("value").value.trim() || "0",
      gas: Number($("gas").value) || 1_000_000,
      label: "call the contract",
    }],
  };
}

function run() {
  const error = $("asm-error");
  error.hidden = true;
  let dbg;
  try {
    dbg = new Debugger(JSON.stringify(buildRequest()));
  } catch (e) {
    error.textContent = e.message ?? String(e);
    error.hidden = false;
    showPanel("program");
    return;
  }
  app.dbg?.free();
  app.dbg = dbg;
  app.summary = JSON.parse(dbg.summary());
  app.gas = dbg.gasSeries();
  app.ops = dbg.opSeries();
  app.depth = dbg.depthSeries();
  app.pcs = dbg.pcSeries();
  app.codes = dbg.codeSeries();
  app.total = dbg.stepCount();
  app.cache.clear();
  app.listingCode = -1;
  app.view = [0, Math.max(1, app.total)];
  analyse();
  renderTxs();
  renderCalls();
  renderEvents();
  $("scope-empty").hidden = app.total > 0;
  app.base = null;
  setStep(0);
}

/** Which instructions ran, and which steps ended a frame with a revert or halt. */
function analyse() {
  app.executed = app.summary.codes.map(() => new Set());
  app.faults = new Set();
  const txEnds = new Set(app.summary.txs.map((t) => t.firstStep + t.stepCount - 1));
  for (let i = 0; i < app.total; i++) {
    app.executed[app.codes[i]].add(app.pcs[i]);
    const ended = txEnds.has(i) || (i + 1 < app.total && app.depth[i + 1] < app.depth[i]);
    const op = app.ops[i];
    if (ended && op !== 0x00 && op !== 0xf3 && op !== 0xff) app.faults.add(i);
  }
}

// ---------------------------------------------------------------- step state

function stepData(i) {
  let s = app.cache.get(i);
  if (!s) {
    s = JSON.parse(app.dbg.step(i));
    app.cache.set(i, s);
    if (app.cache.size > 400) app.cache.delete(app.cache.keys().next().value);
  }
  return s;
}

function txOf(i) {
  return app.summary.txs.findLast((t) => t.firstStep <= i) ?? app.summary.txs[0];
}

function setStep(i) {
  if (app.total === 0) {
    renderEmpty();
    return;
  }
  i = Math.max(0, Math.min(app.total - 1, i));
  app.step = i;
  const [lo, hi] = app.view;
  if (i < lo || i >= hi) {
    const w = hi - lo;
    const start = Math.max(0, Math.min(app.total - w, i - Math.floor(w / 2)));
    app.view = [start, start + w];
    app.base = null;
  }
  const s = stepData(i);
  const prev = i > 0 ? stepData(i - 1) : null;
  const tx = txOf(i);
  const frame = tx.frames[s.frame];

  $("ro-step").textContent = `${fmt.format(i + 1)} of ${fmt.format(app.total)}`;
  $("ro-pc").textContent = "0x" + s.pc.toString(16).padStart(4, "0");
  $("ro-gas").textContent = `${fmt.format(app.gas[i])} of ${fmt.format(tx.gasLimit)}`;
  $("ro-depth").textContent = String(s.depth);

  $("ex-op").textContent = s.op;
  $("ex-text").textContent = s.describe;
  $("ex-cost").textContent = s.forwarded != null
    ? `${fmt.format(s.cost)} gas, ${fmt.format(s.forwarded)} passed on`
    : `${fmt.format(s.cost)} gas`;

  renderListing(s, frame);
  renderStack(s);
  renderMemory(s, prev && prev.frame === s.frame && prev.tx === s.tx ? prev : null);
  renderStorage(s, frame);
  markCurrent(s, tx);
  drawScope();
}

function renderEmpty() {
  $("ex-op").textContent = "—";
  $("ex-text").textContent = "No instructions ran. The transaction was rejected or the account has no code.";
  $("ex-cost").textContent = "";
  for (const id of ["listing", "stack", "memory", "storage"]) $(id).replaceChildren();
  drawScope();
}

// ---------------------------------------------------------------- panels

function renderListing(s, frame) {
  const listing = $("listing");
  if (app.listingCode !== s.code) {
    app.listingCode = s.code;
    app.rows = new Map();
    const ran = app.executed[s.code];
    const frag = document.createDocumentFragment();
    for (const ins of app.summary.codes[s.code].listing) {
      const row = el("div", { class: "row" + (ran.has(ins.pc) ? "" : " unrun") + (ins.op === 0x5b ? " dest" : ""), role: "listitem", "data-pc": ins.pc },
        el("span", { class: "pc" }, ins.pc.toString(16).padStart(4, "0")),
        el("span", { class: "mn" }, ins.name),
        el("span", { class: "arg" }, ins.immediate ?? ""));
      app.rows.set(ins.pc, row);
      frag.append(row);
    }
    listing.replaceChildren(frag);
  }
  listing.querySelector(".now")?.classList.remove("now");
  const row = app.rows.get(s.pc);
  if (row) {
    row.classList.add("now");
    const top = row.offsetTop - listing.offsetTop;
    if (top < listing.scrollTop + 20 || top > listing.scrollTop + listing.clientHeight - 40) {
      listing.scrollTop = top - listing.clientHeight / 3;
    }
  }
  const where = frame.address === frame.codeAddress ? short(frame.address) : `${short(frame.address)}, code from ${short(frame.codeAddress)}`;
  $("code-where").textContent = `${frame.kind} into ${where} at depth ${frame.depth}`;
}

function inputRows(s) {
  if (s.opByte >= 0x80 && s.opByte <= 0x8f) return new Set([s.opByte - 0x80]);
  if (s.opByte >= 0x90 && s.opByte <= 0x9f) return new Set([0, s.opByte - 0x8f]);
  return new Set(Array.from({ length: s.inputs }, (_, k) => k));
}

function renderStack(s) {
  const inputs = inputRows(s);
  $("stack-count").textContent = `${s.stack.length} of 1024`;
  if (s.stack.length === 0) {
    $("stack").replaceChildren(el("li", { class: "empty" }, "Empty"));
    return;
  }
  $("stack").replaceChildren(...s.stack.map((v, k) =>
    el("li", { class: inputs.has(k) ? "input" : "" }, el("span", { class: "i" }, String(k)), el("span", { class: "v", html: hexValue(v) }))));
}

function renderMemory(s, prev) {
  const per = $("memory").clientWidth >= 560 ? 32 : 16;
  const bytes = s.memory.length / 2;
  $("memory-count").textContent = `${fmt.format(bytes)} bytes`;
  if (bytes === 0) {
    $("memory").replaceChildren(el("p", { class: "empty" }, "Empty"));
    return;
  }
  const old = prev?.memory ?? null;
  const limit = Math.min(bytes, 4096);
  let html = "";
  for (let off = 0; off < limit; off += per) {
    let cells = "";
    for (let b = off; b < Math.min(off + per, bytes); b++) {
      const byte = s.memory.substr(b * 2, 2);
      const before = old === null ? null : old.substr(b * 2, 2);
      const hot = before !== null && (before === "" ? byte !== "00" : before !== byte);
      const cls = (hot ? "hot" : "") + (byte === "00" && !hot ? " z" : "");
      cells += `<b class="${cls}">${byte}</b>${(b + 1) % 8 === 0 ? " " : ""}`;
    }
    html += `<div class="mrow"><span class="off">${off.toString(16).padStart(4, "0")}</span><span class="bytes">${cells}</span></div>`;
  }
  if (bytes > limit) html += `<p class="empty">${fmt.format(bytes - limit)} more bytes not shown</p>`;
  $("memory").innerHTML = html;
}

function renderStorage(s, frame) {
  $("storage-where").textContent = `Account ${short(frame.address)}. A dot marks slots changed in this transaction.`;
  if (s.storage.length === 0) {
    $("storage").replaceChildren(el("tr", {}, el("td", { colspan: "2", class: "empty" }, "No storage")));
    return;
  }
  $("storage").replaceChildren(...s.storage.map((r) =>
    el("tr", { class: (r.dirty ? "dirty" : "") + (r.changed ? " changed" : "") }, el("td", {}, r.key), el("td", {}, r.value))));
}

function renderTxs() {
  $("txs").replaceChildren(...app.summary.txs.map((t, n) => {
    const ok = t.success;
    let detail = "";
    if (t.error) detail = t.error;
    else if (t.created) detail = `created ${short(t.created)}`;
    else if (!ok && t.status === "revert") detail = decodeRevert(t.output) || "no reason given";
    else if (t.output.length === 66) {
      const v = BigInt(t.output);
      detail = `returned ${v < 2n ** 53n ? fmt.format(v) : t.output.slice(0, 18) + "…"}`;
    }
    else if (t.output !== "0x") detail = `returned ${(t.output.length - 2) / 2} bytes`;
    return el("li", { "data-tx": n },
      el("button", { onclick: () => jump(t.stepCount ? t.firstStep : null) },
        el("span", { class: "n" }, String(n + 1)),
        el("span", { class: "label" }, t.label),
        el("span", { class: "gas" }, `${fmt.format(t.gasUsed)} gas`),
        el("span", { class: "status " + (ok ? "ok" : "bad") }, ok ? "Succeeded" : t.error ? "Rejected" : t.status === "revert" ? "Reverted" : capitalise(t.status)),
        detail ? el("span", { class: "detail" }, detail) : null));
  }));
}

function capitalise(s) {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function renderCalls() {
  const items = [];
  app.summary.txs.forEach((t, n) => {
    t.frames.forEach((f, k) => {
      const target = f.precompile ? `${f.precompile} precompile` : short(f.kind.startsWith("CREATE") ? f.address : f.codeAddress);
      const r = f.result;
      const outcome = !r ? "" : r.success ? "ok" : r.status === "revert" ? "reverted" : r.status;
      const used = r ? fmt.format(Math.max(0, f.gasLimit - r.gasLeft)) : "?";
      const value = BigInt(f.value) > 0n ? `, ${wei(f.value)}` : "";
      const target_step = f.firstStep ?? f.openedBy;
      items.push(el("li", { "data-tx": n, "data-frame": k, style: `padding-left:${f.depth * 14}px` },
        el("button", { onclick: () => jump(target_step) },
          el("span", {}, el("span", { class: "kind" }, f.kind), target),
          el("span", { class: "meta" }, `tx ${n + 1}${value}, ${used} gas, `, el("span", { class: r?.success ? "ok" : "bad" }, outcome)))));
    });
  });
  $("calls").replaceChildren(...items);
}

function renderEvents() {
  const items = [];
  app.summary.txs.forEach((t, n) => {
    for (const log of t.logs) {
      const name = topicNames.get(log.topics[0]) ?? (log.topics.length ? `Topic ${log.topics[0].slice(0, 10)}…` : "Anonymous event");
      const args = log.topics.slice(1).map((x) => {
        const v = BigInt(x);
        return v < 2n ** 160n && v > 2n ** 16n ? short("0x" + x.slice(-40)) : fmt.format(v);
      });
      if (log.data !== "0x" && log.data.length <= 66) args.push(fmt.format(BigInt(log.data)));
      else if (log.data !== "0x") args.push(`${(log.data.length - 2) / 2} bytes`);
      items.push(el("li", { "data-step": log.step },
        el("button", { onclick: () => jump(log.step) },
          el("span", {}, el("span", { class: "name" }, `${name}(${args.join(", ")})`), log.reverted ? el("span", { class: "reverted" }, "rolled back") : null),
          el("span", { class: "meta" }, `tx ${n + 1}, from ${short(log.address)}`))));
    }
  });
  $("events").replaceChildren(...(items.length ? items : [el("li", { class: "empty" }, "No events in this run")]));
}

function markCurrent(s, tx) {
  for (const li of document.querySelectorAll("#txs li")) li.classList.toggle("current", Number(li.dataset.tx) === tx.index);
  for (const li of document.querySelectorAll("#calls li")) {
    li.classList.toggle("current", Number(li.dataset.tx) === tx.index && Number(li.dataset.frame) === s.frame);
  }
}

// ---------------------------------------------------------------- the scope

function drawScope() {
  const canvas = $("scope");
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  const h = canvas.clientHeight;
  if (w === 0 || h === 0) return;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    app.base = null;
  }
  const ctx = canvas.getContext("2d");
  if (!app.base) app.base = drawBase(w, h, dpr);
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.drawImage(app.base, 0, 0);
  if (app.total === 0) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const [lo, hi] = app.view;
  const x = ((app.step - lo + 0.5) / (hi - lo)) * w;
  ctx.strokeStyle = color("--ch1");
  ctx.lineWidth = 1;
  ctx.shadowColor = color("--ch1");
  ctx.shadowBlur = 8;
  ctx.beginPath();
  ctx.moveTo(x, 0);
  ctx.lineTo(x, h);
  ctx.stroke();
  ctx.shadowBlur = 0;
  const y = gasY(app.step, h);
  ctx.fillStyle = "#fff4d8";
  ctx.beginPath();
  ctx.arc(x, y, 3.5, 0, Math.PI * 2);
  ctx.fill();
  const [min, max] = ranges[txOf(app.step).index] ?? [0, 0];
  ctx.fillStyle = "#6f8587";
  ctx.font = "500 11px 'Red Hat Mono', monospace";
  const label = app.summary.txs.length > 1 ? `tx ${txOf(app.step).index + 1}: ` : "";
  ctx.fillText(`${label}${fmt.format(Math.max(0, min))} to ${fmt.format(max)} gas used`, 6, 28);
}

/** Each transaction gets its own vertical scale: gas used within the visible window. */
let ranges = [];
const PAD_TOP = 36;
const DEPTH_BAND = 30;

function computeRanges() {
  const [lo, hi] = app.view;
  ranges = app.summary.txs.map((t) => {
    const a = Math.max(lo, t.firstStep);
    const b = Math.min(hi, t.firstStep + t.stepCount);
    let min = Infinity;
    let max = -Infinity;
    for (let i = a; i < b; i++) {
      min = Math.min(min, app.gas[i]);
      max = Math.max(max, app.gas[i]);
    }
    return max > min ? [min, max] : [min - 1, max + 1];
  });
}

function gasY(i, h, g = app.gas[i]) {
  const [min, max] = ranges[txOf(i).index] ?? [0, 1];
  const top = PAD_TOP;
  const bottom = h - DEPTH_BAND - 10;
  return bottom - ((g - min) / (max - min)) * (bottom - top);
}

function drawBase(w, h, dpr) {
  const off = document.createElement("canvas");
  off.width = Math.round(w * dpr);
  off.height = Math.round(h * dpr);
  const ctx = off.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.fillStyle = color("--screen");
  ctx.fillRect(0, 0, w, h);

  // Graticule: ten divisions across, like a scope screen.
  ctx.strokeStyle = color("--screen-line");
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let k = 1; k < 10; k++) {
    const x = Math.round((k * w) / 10) + 0.5;
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
  }
  for (let k = 1; k < 4; k++) {
    const y = Math.round((k * h) / 4) + 0.5;
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
  }
  ctx.stroke();
  if (app.total === 0) return off;

  const [lo, hi] = app.view;
  const n = hi - lo;
  const xOf = (i) => ((i - lo + 0.5) / n) * w;
  computeRanges();

  // Transaction boundaries, labelled unless they sit too close together.
  ctx.font = "600 11px 'Archivo', sans-serif";
  ctx.fillStyle = "#6f8587";
  ctx.strokeStyle = "#3a4f53";
  ctx.setLineDash([3, 4]);
  let lastLabel = -Infinity;
  for (const t of app.summary.txs) {
    if (t.stepCount === 0 || t.firstStep < lo || t.firstStep >= hi) continue;
    const x = Math.round(xOf(t.firstStep) - (0.5 / n) * w) + 0.5;
    ctx.beginPath();
    ctx.moveTo(x, 16);
    ctx.lineTo(x, h);
    ctx.stroke();
    if (app.summary.txs.length > 1 && x - lastLabel > 34) {
      ctx.fillText(`tx ${t.index + 1}`, x + 4, h - DEPTH_BAND - 2);
      lastLabel = x;
    }
  }
  ctx.setLineDash([]);

  // CH2: call depth, as a stepped trace in the bottom band.
  let maxDepth = 1;
  for (let i = lo; i < hi; i++) maxDepth = Math.max(maxDepth, app.depth[i]);
  const depthY = (d) => h - 6 - (d / maxDepth) * (DEPTH_BAND - 10);
  ctx.strokeStyle = color("--ch2");
  ctx.lineWidth = 1.2;
  ctx.beginPath();
  ctx.moveTo(0, depthY(app.depth[lo]));
  for (let i = lo + 1; i < hi; i++) {
    if (app.depth[i] !== app.depth[i - 1]) {
      const x = xOf(i) - (0.5 / n) * w;
      ctx.lineTo(x, depthY(app.depth[i - 1]));
      ctx.lineTo(x, depthY(app.depth[i]));
    }
  }
  ctx.lineTo(w, depthY(app.depth[hi - 1]));
  ctx.stroke();

  // Event markers along the top edge.
  const tick = (i, c, len) => {
    const x = Math.round(xOf(i)) + 0.5;
    ctx.strokeStyle = c;
    ctx.beginPath();
    ctx.moveTo(x, 2);
    ctx.lineTo(x, 2 + len);
    ctx.stroke();
  };
  ctx.lineWidth = 1.5;
  for (let i = lo; i < hi; i++) {
    const op = app.ops[i];
    if (op === SSTORE) tick(i, color("--ch3"), 10);
    else if (isLog(op)) tick(i, color("--ch4"), 10);
    else if (isCall(op)) tick(i, color("--ch2"), 6);
    if (app.faults.has(i)) tick(i, color("--fault"), 14);
  }

  // CH1: gas used, drawn with a phosphor glow. Wide views draw a min/max envelope per pixel.
  ctx.strokeStyle = color("--ch1");
  ctx.lineWidth = 1.6;
  ctx.lineJoin = "round";
  ctx.shadowColor = "rgba(242, 179, 61, 0.65)";
  ctx.shadowBlur = 6;
  ctx.beginPath();
  const starts = new Set(app.summary.txs.map((t) => t.firstStep));
  if (n <= w * 2) {
    for (let i = lo; i < hi; i++) {
      const x = xOf(i);
      const y = gasY(i, h);
      if (i === lo || starts.has(i)) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
  } else {
    for (let px = 0; px < w; px++) {
      const a = lo + Math.floor((px / w) * n);
      const b = Math.max(a + 1, lo + Math.floor(((px + 1) / w) * n));
      let mn = Infinity;
      let mx = -Infinity;
      for (let i = a; i < b; i++) {
        const y = gasY(i, h);
        mn = Math.min(mn, y);
        mx = Math.max(mx, y);
      }
      if (px === 0) ctx.moveTo(px, mx);
      ctx.lineTo(px, mx);
      ctx.lineTo(px, mn);
    }
  }
  ctx.stroke();
  ctx.shadowBlur = 0;

  ctx.fillStyle = "#6f8587";
  ctx.font = "500 11px 'Red Hat Mono', monospace";
  ctx.textAlign = "right";
  ctx.fillText(n < app.total ? `steps ${fmt.format(lo + 1)}–${fmt.format(hi)}` : `${fmt.format(app.total)} steps`, w - 6, 28);
  ctx.textAlign = "left";
  return off;
}

// ---------------------------------------------------------------- navigation

function jump(i) {
  if (i === null || i === undefined) return;
  setStep(i);
  if (matchMedia("(max-width: 760px)").matches) window.scrollTo({ top: 0, behavior: "smooth" });
}

function find(from, pred) {
  for (let i = from + 1; i < app.total; i++) if (pred(i)) return i;
  return null;
}

const nav = {
  next: () => setStep(app.step + 1),
  prev: () => setStep(app.step - 1),
  first: () => setStep(0),
  last: () => setStep(app.total - 1),
  over: () => {
    const d = app.depth[app.step];
    setStep(find(app.step, (i) => app.depth[i] <= d) ?? app.total - 1);
  },
  out: () => {
    const d = app.depth[app.step];
    const tx = txOf(app.step);
    const end = tx.firstStep + tx.stepCount - 1;
    setStep(d === 0 ? end : find(app.step, (i) => app.depth[i] < d) ?? end);
  },
  write: () => {
    const j = find(app.step, (i) => app.ops[i] === SSTORE);
    if (j !== null) setStep(j);
  },
  call: () => {
    const j = find(app.step, (i) => isCall(app.ops[i]));
    if (j !== null) setStep(j);
  },
  zoomIn: () => zoom(1 / 4),
  zoomOut: () => zoom(4),
  fit: () => {
    app.view = [0, Math.max(1, app.total)];
    app.base = null;
    drawScope();
  },
};

function zoom(factor) {
  const [lo, hi] = app.view;
  const w = Math.max(24, Math.min(app.total, Math.round((hi - lo) * factor)));
  const start = Math.max(0, Math.min(app.total - w, app.step - Math.floor(w / 2)));
  app.view = [start, start + w];
  app.base = null;
  drawScope();
}

function bindControls() {
  const buttons = {
    "btn-first": nav.first, "btn-prev": nav.prev, "btn-next": nav.next, "btn-last": nav.last,
    "btn-over": nav.over, "btn-out": nav.out, "btn-write": nav.write, "btn-call": nav.call,
    "btn-zoom-in": nav.zoomIn, "btn-zoom-out": nav.zoomOut, "btn-fit": nav.fit,
  };
  for (const [id, fn] of Object.entries(buttons)) $(id).addEventListener("click", fn);
  $("run").addEventListener("click", run);
  $("source").addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") run();
  });

  // Scrub by clicking or dragging on the screen.
  const canvas = $("scope");
  let dragging = false;
  let pending = null;
  const stepAt = (clientX) => {
    const r = canvas.getBoundingClientRect();
    const [lo, hi] = app.view;
    return lo + Math.floor(((clientX - r.left) / r.width) * (hi - lo));
  };
  const scrub = (clientX) => {
    pending = clientX;
    requestAnimationFrame(() => {
      if (pending !== null) setStep(stepAt(pending));
      pending = null;
    });
  };
  canvas.addEventListener("pointerdown", (e) => {
    dragging = true;
    canvas.setPointerCapture(e.pointerId);
    scrub(e.clientX);
  });
  canvas.addEventListener("pointermove", (e) => dragging && scrub(e.clientX));
  canvas.addEventListener("pointerup", () => (dragging = false));
  canvas.addEventListener("pointercancel", () => (dragging = false));

  $("listing").addEventListener("click", (e) => {
    const row = e.target.closest(".row");
    if (!row) return;
    const pc = Number(row.dataset.pc);
    const code = app.listingCode;
    const match = (i) => app.codes[i] === code && app.pcs[i] === pc;
    const j = find(app.step, match) ?? find(-1, match);
    if (j !== null) setStep(j);
  });

  document.addEventListener("keydown", (e) => {
    if (e.target.closest("input, textarea, select")) return;
    const keys = {
      ArrowRight: e.shiftKey ? nav.over : nav.next,
      ArrowLeft: nav.prev,
      ArrowUp: e.shiftKey ? nav.out : null,
      Home: nav.first,
      End: nav.last,
      s: nav.write,
      c: nav.call,
      "+": nav.zoomIn,
      "=": nav.zoomIn,
      "-": nav.zoomOut,
      0: nav.fit,
    };
    const fn = keys[e.key];
    if (fn) {
      e.preventDefault();
      fn();
    }
  });

  for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => showPanel(tab.dataset.panel));
  showPanel("code");
  new ResizeObserver(() => {
    app.base = null;
    drawScope();
  }).observe(canvas);
}

/** On phones one panel shows at a time; on wider screens all panels are visible. */
function showPanel(name) {
  for (const tab of document.querySelectorAll(".tab")) tab.setAttribute("aria-pressed", String(tab.dataset.panel === name));
  for (const m of document.querySelectorAll(".deck .module")) m.classList.toggle("shown", m.id === `panel-${name}`);
  for (const col of document.querySelectorAll(".deck .col")) col.classList.toggle("shown", !!col.querySelector(".module.shown"));
}

main();
