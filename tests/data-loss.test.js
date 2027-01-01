// Run: node --test tests/data-loss.test.js
// Loads the real popup.js / service-worker.js with a fake DOM and chrome.storage.
// All secrets below are made up.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT = path.join(__dirname, "..");
const ENC = "local2fa_encrypted";
const PENDING = "local2fa_pending";
const A = { issuer: "Example", label: "user", secret: "AAAAAAAAAAAAAAAA" };
const B = { issuer: "Example", label: "user", secret: "BBBBBBBBBBBBBBBB" };
const C = { issuer: "Other", label: "user", secret: "CCCCCCCCCCCCCCCC" };

function fakeElement() {
  const classes = new Set();
  let text = "";
  return {
    style: {}, dataset: {}, children: [], listeners: {}, value: "", innerHTML: "",
    get textContent() { return text; },
    set textContent(v) { text = this.innerHTML = String(v); },
    classList: {
      add: c => classes.add(c),
      remove: c => classes.delete(c),
      contains: c => classes.has(c),
      toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
    },
    addEventListener(type, fn) { this.listeners[type] = fn; },
    appendChild() {}, remove() {}, querySelector: () => null, querySelectorAll: () => [],
  };
}

// disk: plain object that outlives a popup; writes: every value ever stored
function load(files, disk, writes = []) {
  const elements = {};
  const local = {
    async get(keys) {
      const out = {};
      for (const k of [].concat(keys)) if (k in disk) out[k] = structuredClone(disk[k]);
      return out;
    },
    async set(obj) {
      writes.push(JSON.stringify(obj));
      Object.assign(disk, JSON.parse(JSON.stringify(obj)));
    },
    async remove(keys) { for (const k of [].concat(keys)) delete disk[k]; },
  };
  const event = { addListener() {} };
  const ctx = vm.createContext({
    crypto, TextEncoder, TextDecoder, URL, URLSearchParams, btoa, atob,
    console: { log() {}, error() {} },
    setInterval: () => 0, clearInterval() {}, setTimeout: () => 0, confirm: () => true,
    chrome: {
      storage: { local },
      runtime: { onInstalled: event },
      contextMenus: { onClicked: event },
    },
    document: {
      body: fakeElement(),
      getElementById: id => (elements[id] ??= fakeElement()),
      createElement: fakeElement,
      addEventListener() {},
      querySelectorAll: () => [],
      querySelector: () => ({ value: "merge" }),
    },
  });
  for (const f of files) vm.runInContext(fs.readFileSync(path.join(ROOT, f), "utf8"), ctx, { filename: f });
  const run = code => vm.runInContext(code, ctx);
  return { run, el: id => (elements[id] ??= fakeElement()), writes };
}

function openPopup(disk, writes) {
  const p = load(["lib/otpauth.js", "popup/popup.js"], disk, writes);
  p.run("bindAllEvents()");
  p.secrets = () => p.run("(accountsCache || []).map(a => a.secret).join()");
  p.visible = name => p.run(`!screens.${name}.classList.contains("hidden")`);
  p.enterNewPin = async pin => {
    p.run(`pinBuffer = "${pin}"`);
    await p.run("submitPinSetup()");
    p.run(`pinBuffer = "${pin}"`);
    await p.run("submitPinSetup()");
  };
  p.unlock = async pin => {
    p.run("startPinUnlock()");
    await new Promise(setImmediate); // let the async lockout check clear the buffer first
    p.run(`pinBuffer = "${pin}"`);
    await p.run("submitPinUnlock()");
  };
  return p;
}

async function diskWith(accounts, writes) {
  const disk = {};
  const p = openPopup(disk, writes);
  p.run("startPinSetup()");
  await p.enterNewPin("1234");
  await p.run(`saveAccounts(${JSON.stringify(accounts)})`);
  return { disk, popup: p };
}

const rightClickSave = (disk, acc) =>
  load(["service-worker.js"], disk).run(`saveAccountToStorage(${JSON.stringify(acc)})`);

function corrupt(blob) {
  const bytes = Buffer.from(blob.ciphertext, "base64");
  bytes[0] ^= 1;
  blob.ciphertext = bytes.toString("base64");
}

test("PIN change keeps accounts and queued accounts, never writes plaintext", async () => {
  const writes = [];
  const { disk, popup } = await diskWith([A], writes);
  await rightClickSave(disk, C);

  popup.el("btn-change-pin").listeners.click();
  await popup.enterNewPin("5678");

  const reopened = openPopup(disk, writes);
  await reopened.unlock("5678");
  assert.equal(reopened.secrets(), [A.secret, C.secret].join());
  for (const s of [A.secret, C.secret]) assert.ok(!writes.join().includes(s));

  const oldPin = openPopup(disk);
  await oldPin.unlock("1234");
  assert.equal(oldPin.secrets(), "");
});

test("closing the popup midway through a PIN change leaves the old PIN working", async () => {
  const { disk, popup } = await diskWith([A]);
  const before = JSON.stringify(disk);
  popup.el("btn-change-pin").listeners.click();
  popup.run('pinBuffer = "5678"');
  await popup.run("submitPinSetup()");
  assert.equal(JSON.stringify(disk), before);

  const reopened = openPopup(disk);
  await reopened.unlock("1234");
  assert.equal(reopened.secrets(), A.secret);
});

test("plaintext queue left by the old PIN change bug is recovered and removed", async () => {
  const disk = { [PENDING]: [A] };
  const p = openPopup(disk);
  p.run("startPinSetup()");
  await p.enterNewPin("1234");
  assert.equal(p.secrets(), A.secret);
  assert.ok(!JSON.stringify(disk).includes(A.secret));
});

test("unreadable accounts show an error and are not overwritten", async () => {
  const { disk } = await diskWith([A]);
  await rightClickSave(disk, C);
  corrupt(disk[ENC]);
  const before = { enc: JSON.stringify(disk[ENC]), pending: JSON.stringify(disk[PENDING]) };

  const p = openPopup(disk);
  await p.unlock("1234");
  assert.ok(p.visible("pinUnlock"));
  assert.match(p.el("pin-unlock-error").textContent, /could not be read/);
  assert.equal(p.el("pin-unlock-error").style.display, "");
  await assert.rejects(p.run("saveAccounts([])"));
  assert.equal(JSON.stringify(disk[ENC]), before.enc);
  assert.equal(JSON.stringify(disk[PENDING]), before.pending);
});

test("unreadable pending queue shows an error and is not overwritten", async () => {
  const { disk } = await diskWith([A]);
  await rightClickSave(disk, C);
  corrupt(disk[PENDING]);
  const before = JSON.stringify(disk[PENDING]);

  await assert.rejects(rightClickSave(disk, B), /could not be read/);
  const p = openPopup(disk);
  await p.unlock("1234");
  assert.equal(p.secrets(), A.secret);
  assert.match(p.el("toast-text").innerHTML, /could not be read/);
  assert.ok(p.el("toast").classList.contains("show"));
  assert.equal(JSON.stringify(disk[PENDING]), before);
});

test("same name with a different secret is kept: queue, import and manual add", async () => {
  const { disk } = await diskWith([A]);
  await rightClickSave(disk, B);
  await rightClickSave(disk, { ...B, secret: C.secret });
  await assert.rejects(rightClickSave(disk, B), /already in queue/);
  const p = openPopup(disk);
  await p.unlock("1234");
  assert.equal(p.secrets(), [A.secret, B.secret, C.secret].join());

  const D = "DDDDDDDDDDDDDDDD", E = "EEEEEEEEEEEEEEEE";
  p.run(`pendingImportData = { accounts: ${JSON.stringify([A, { ...A, secret: D }])} }`);
  await p.run("handleImportConfirm()");

  p.run("showAddModal()");
  const fields = { issuer: A.issuer, label: A.label, secret: E, digits: "6", period: "30", algorithm: "SHA1" };
  for (const [k, v] of Object.entries(fields)) p.el("add-" + k).value = v;
  await p.el("add-save").listeners.click();
  await p.el("add-save").listeners.click(); // exact duplicate is still refused

  const reopened = openPopup(disk);
  await reopened.unlock("1234");
  assert.equal(reopened.secrets(), [A.secret, B.secret, C.secret, D, E].join());
});
