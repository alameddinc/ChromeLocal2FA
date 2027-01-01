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
    appendChild() {}, remove() {}, click() {}, querySelector: () => null, querySelectorAll: () => [],
  };
}

// navigator.locks shared by every window and worker on the same disk
const lockTails = new WeakMap();
function fakeLocks(disk) {
  return {
    request(_name, fn) {
      const result = (lockTails.get(disk) ?? Promise.resolve()).then(() => fn());
      lockTails.set(disk, result.catch(() => {}));
      return result;
    },
  };
}

// disk: plain object that outlives a popup; writes: every value ever stored
function load(files, disk, writes = []) {
  const elements = {};
  const hooks = {}; // beforeClear: runs just before the storage is erased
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
    async clear() { await hooks.beforeClear?.(); for (const k of Object.keys(disk)) delete disk[k]; },
  };
  const importMode = { value: "merge" };
  const downloads = []; // contents of every file offered to the user
  const event = { addListener() {} };
  const ctx = vm.createContext({
    navigator: { locks: fakeLocks(disk) },
    crypto, TextEncoder, TextDecoder, URL, URLSearchParams, btoa, atob,
    Blob: class extends Blob { constructor(parts, o) { super(parts, o); downloads.push(parts.join("")); } },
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
      querySelector: () => importMode,
    },
  });
  for (const f of files) vm.runInContext(fs.readFileSync(path.join(ROOT, f), "utf8"), ctx, { filename: f });
  const run = code => vm.runInContext(code, ctx);
  return { run, el: id => (elements[id] ??= fakeElement()), writes, downloads, importMode, hooks };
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
  p.click = id => p.el(id).listeners.click();
  p.pick = (id, text) => p.el(id).listeners.change({ target: { files: [{ text: async () => text }] } });
  p.shown = id => !p.el(id).classList.contains("hidden");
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

// ─── Backup before bulk delete ───────────────────────

const backupJson = accounts => JSON.stringify({ accounts, version: 1 });

async function askReplace(popup, accounts) {
  await popup.pick("import-file", backupJson(accounts));
  popup.importMode.value = "replace";
  await popup.click("btn-import-confirm");
}

test("replace shows the count and changes nothing without a checked backup", async () => {
  const { disk, popup } = await diskWith([A, B]);
  const before = JSON.stringify(disk);
  await askReplace(popup, [C]);
  assert.match(popup.el("backup-title").textContent, /2 account/);
  assert.match(popup.el("backup-desc").textContent, /deletes the 2 account/);
  assert.match(popup.el("backup-warning").textContent, /NOT encrypted.*safe/);

  await popup.click("btn-backup-confirm"); // no backup at all
  await popup.click("btn-backup-save");
  await popup.click("btn-backup-confirm"); // download offered, never checked
  for (const wrong of ["not json", "null", backupJson([A])]) {
    await popup.pick("backup-file", wrong);
    assert.equal(popup.el("btn-backup-confirm").disabled, true);
    await popup.click("btn-backup-confirm");
  }
  assert.equal(JSON.stringify(disk), before);

  await popup.pick("backup-file", popup.downloads[0]);
  popup.click("btn-backup-cancel"); // given up at the last step
  await popup.click("btn-backup-confirm");
  assert.equal(JSON.stringify(disk), before);
  assert.equal(popup.secrets(), [A.secret, B.secret].join());
});

test("replace runs after the backup is checked, and the backup restores the old list", async () => {
  const { disk, popup } = await diskWith([A, B]);
  await askReplace(popup, [C]);
  await popup.click("btn-backup-save");
  await popup.pick("backup-file", popup.downloads[0]);
  await popup.click("btn-backup-confirm");

  const reopened = openPopup(disk);
  await reopened.unlock("1234");
  assert.equal(reopened.secrets(), C.secret);
  await reopened.pick("import-file", popup.downloads[0]);
  await reopened.click("btn-import-confirm");
  assert.equal(reopened.secrets(), [C.secret, A.secret, B.secret].join());
});

test("forgot PIN changes nothing without a checked, up to date backup", async () => {
  const { disk } = await diskWith([A]);
  const before = JSON.stringify(disk);
  const p = openPopup(disk);
  await p.click("btn-forgot");
  await p.click("btn-backup-confirm");
  await p.click("btn-backup-save");
  await p.click("btn-backup-confirm");
  await p.pick("backup-file", backupJson([A]));
  await p.click("btn-backup-confirm");
  await p.pick("backup-file", p.downloads[0]);
  p.click("btn-backup-cancel");
  await p.click("btn-backup-confirm");
  assert.equal(JSON.stringify(disk), before);

  // An account saved after the check is not in the backup: refuse to erase
  await p.click("btn-forgot");
  await p.pick("backup-file", p.downloads[0]);
  await rightClickSave(disk, C);
  const withQueue = JSON.stringify(disk);
  await p.click("btn-backup-confirm");
  assert.match(p.el("backup-status").textContent, /changed/);
  assert.equal(JSON.stringify(disk), withQueue);
});

test("forgot PIN backup holds no plaintext and restores with the old PIN", async () => {
  const { disk } = await diskWith([A]);
  await rightClickSave(disk, C);
  const p = openPopup(disk);
  await p.click("btn-forgot");
  await p.click("btn-backup-save");
  const [backup] = p.downloads;
  for (const s of [A.secret, C.secret]) assert.ok(!backup.includes(s));
  await p.pick("backup-file", backup);
  await p.click("btn-backup-confirm");
  assert.deepEqual(disk, {});
  assert.ok(p.visible("pinSetup"));

  await p.enterNewPin("5678");
  await p.run(`saveAccounts(${JSON.stringify([B])})`);
  const before = JSON.stringify(disk);
  await p.pick("import-file", backup);
  p.el("restore-pin").value = "9999";
  await p.click("btn-restore-confirm");
  assert.match(p.el("restore-error").textContent, /Wrong PIN/);
  assert.equal(JSON.stringify(disk), before);

  p.el("restore-pin").value = "1234";
  await p.click("btn-restore-confirm");
  assert.ok(p.shown("import-overlay"));
  await p.click("btn-import-confirm");

  const reopened = openPopup(disk);
  await reopened.unlock("5678"); // the new PIN stays
  assert.equal(reopened.secrets(), [B.secret, A.secret, C.secret].join());
});

test("import reads the stored list, not the one in memory", async () => {
  for (const mode of ["merge", "replace"]) {
    const { disk, popup } = await diskWith([]);
    const other = openPopup(disk);
    await other.unlock("1234");
    await other.run(`saveAccounts(${JSON.stringify([A])})`);

    await popup.pick("import-file", backupJson([C]));
    popup.importMode.value = mode;
    await popup.click("btn-import-confirm");
    if (mode === "merge") {
      assert.equal(popup.secrets(), [A.secret, C.secret].join());
      continue;
    }
    assert.match(popup.el("backup-title").textContent, /1 account/);
    await popup.click("btn-backup-save");
    await popup.pick("backup-file", popup.downloads[0]);
    await other.run(`saveAccounts(${JSON.stringify([A, B])})`); // after the check
    const before = JSON.stringify(disk);
    await popup.click("btn-backup-confirm");
    assert.match(popup.el("backup-status").textContent, /changed/);
    assert.match(popup.el("backup-title").textContent, /2 account/);
    assert.equal(JSON.stringify(disk), before);
  }
});

test("an account can't be queued between the last check and the erase", async () => {
  const { disk } = await diskWith([A]);
  const p = openPopup(disk);
  await p.click("btn-forgot");
  await p.click("btn-backup-save");
  await p.pick("backup-file", p.downloads[0]);
  let save;
  p.hooks.beforeClear = async () => {
    save = rightClickSave(disk, C).then(() => "saved", err => err.message);
    await new Promise(r => setTimeout(r, 50)); // time enough to land if nothing holds it back
  };
  await p.click("btn-backup-confirm");
  assert.match(await save, /PIN not set up/); // told it was not saved, instead of silently lost
  assert.deepEqual(disk, {});
});
