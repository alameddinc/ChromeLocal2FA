// Local2FA Popup — Encrypted storage, PIN keypad, TOTP, favicon, edit, export/import

const PIN_HASH_KEY = "local2fa_pin_hash";
const PIN_HASH_SALT_KEY = "local2fa_pin_hash_salt"; // salt for PIN verification hash
const SALT_KEY = "local2fa_salt";                    // salt for AES key derivation
const ENCRYPTED_KEY = "local2fa_encrypted";
const PENDING_KEY = "local2fa_pending";              // encrypted queue from service worker
const LOCKOUT_KEY = "local2fa_lockout";
const FAILED_ATTEMPTS_KEY = "local2fa_failed_attempts";
const MAX_ATTEMPTS = 5;
const LOCKOUT_DURATION = 30000;
const MAX_PIN_LENGTH = 6;
const MIN_PIN_LENGTH = 4;

let updateInterval = null;
let pendingImportData = null;
let pendingRestore = null; // encrypted backup waiting for its old PIN
let backupFlow = null;     // bulk delete waiting for a checked backup
let searchQuery = "";

// PIN state
let pinBuffer = "";
let pinMode = "";
let pinSetupFirst = "";
let changingPin = false; // true: re-encrypt existing accounts instead of starting empty

// In-memory decrypted state (dies when popup closes)
let aesKey = null;        // CryptoKey — derived from PIN
let accountsCache = null; // decrypted accounts array
let currentPin = "";      // kept for re-encryption

// ─── Issuer colors & favicon ─────────────────────────

const ISSUER_COLORS = [
  ["#FF6A3D", "#E8442B"],
  ["#3B82F6", "#1E40AF"],
  ["#10B981", "#047857"],
  ["#A855F7", "#6D28D9"],
  ["#F59E0B", "#B45309"],
  ["#EC4899", "#9D174D"],
  ["#06B6D4", "#0E7490"],
  ["#EF4444", "#991B1B"],
];

// Map issuer names → domains for favicon lookup
const ISSUER_DOMAINS = {
  github: "github.com",
  google: "google.com",
  gmail: "google.com",
  aws: "aws.amazon.com",
  amazon: "amazon.com",
  figma: "figma.com",
  slack: "slack.com",
  vercel: "vercel.com",
  linear: "linear.app",
  notion: "notion.so",
  discord: "discord.com",
  twitter: "twitter.com",
  x: "x.com",
  facebook: "facebook.com",
  meta: "meta.com",
  instagram: "instagram.com",
  microsoft: "microsoft.com",
  apple: "apple.com",
  cloudflare: "cloudflare.com",
  dropbox: "dropbox.com",
  gitlab: "gitlab.com",
  bitbucket: "bitbucket.org",
  reddit: "reddit.com",
  twitch: "twitch.tv",
  steam: "steampowered.com",
  epic: "epicgames.com",
  stripe: "stripe.com",
  digitalocean: "digitalocean.com",
  heroku: "heroku.com",
  netlify: "netlify.com",
  npm: "npmjs.com",
  pypi: "pypi.org",
  docker: "docker.com",
  binance: "binance.com",
  coinbase: "coinbase.com",
  kraken: "kraken.com",
  protonmail: "proton.me",
  proton: "proton.me",
  bitwarden: "bitwarden.com",
  "1password": "1password.com",
  lastpass: "lastpass.com",
  namecheap: "namecheap.com",
  godaddy: "godaddy.com",
  ovh: "ovh.com",
  hetzner: "hetzner.com",
  linode: "linode.com",
  vultr: "vultr.com",
  zoom: "zoom.us",
  jira: "atlassian.com",
  atlassian: "atlassian.com",
  trello: "trello.com",
  asana: "asana.com",
  shopify: "shopify.com",
  wordpress: "wordpress.com",
  tumblr: "tumblr.com",
  snapchat: "snapchat.com",
  tiktok: "tiktok.com",
  linkedin: "linkedin.com",
  pinterest: "pinterest.com",
  spotify: "spotify.com",
  "yahoo": "yahoo.com",
};

function getIssuerDomain(issuer) {
  if (!issuer) return null;
  const key = issuer.toLowerCase().replace(/[^a-z0-9]/g, "");
  return ISSUER_DOMAINS[key] || null;
}

function getFaviconUrl(domain) {
  return `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`;
}

function hashStr(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return Math.abs(h);
}

// ─── Screens ─────────────────────────────────────────

const screens = {
  pinSetup: document.getElementById("screen-pin-setup"),
  pinUnlock: document.getElementById("screen-pin-unlock"),
  accounts: document.getElementById("screen-accounts"),
  settings: document.getElementById("screen-settings"),
};

function showScreen(name) {
  Object.values(screens).forEach(s => s.classList.add("hidden"));
  screens[name].classList.remove("hidden");
}

// ─── Crypto ──────────────────────────────────────────

// PIN verification hash: PBKDF2 with dedicated salt (600K iterations).
// Separate from encryption key derivation to prevent key reuse.
const PIN_HASH_ITERATIONS = 600000;
const AES_KEY_ITERATIONS = 300000;

async function hashPinPBKDF2(pin, hashSaltB64) {
  const salt = base64ToArray(hashSaltB64);
  const keyMaterial = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PIN_HASH_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return arrayToBase64(new Uint8Array(bits));
}

async function deriveAESKey(pin, encSaltB64) {
  const salt = base64ToArray(encSaltB64);
  const keyMaterial = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: AES_KEY_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// Derive a secondary AES key for pending queue encryption.
// Uses PIN hash + fixed context string so service worker can encrypt too.
async function derivePendingKey(pinHash) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode("local2fa-pending:" + pinHash), "PBKDF2", false, ["deriveKey"]
  );
  const salt = new TextEncoder().encode("local2fa-pending-salt-v1");
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 1, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(key, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(data));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  return {
    iv: arrayToBase64(iv),
    ciphertext: arrayToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptData(key, ivB64, ciphertextB64) {
  const iv = base64ToArray(ivB64);
  const ciphertext = base64ToArray(ciphertextB64);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return JSON.parse(new TextDecoder().decode(decrypted));
}

function arrayToBase64(arr) {
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function base64ToArray(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

function generateSalt() {
  return arrayToBase64(crypto.getRandomValues(new Uint8Array(16)));
}

// ─── Encrypted Storage ──────────────────────────────

async function getPinHash() {
  const r = await chrome.storage.local.get([PIN_HASH_KEY, PIN_HASH_SALT_KEY]);
  if (!r[PIN_HASH_KEY]) return null;
  return { hash: r[PIN_HASH_KEY], salt: r[PIN_HASH_SALT_KEY] };
}

async function getFailedAttempts() {
  const r = await chrome.storage.local.get(FAILED_ATTEMPTS_KEY);
  return r[FAILED_ATTEMPTS_KEY] || 0;
}

async function setFailedAttempts(n) {
  await chrome.storage.local.set({ [FAILED_ATTEMPTS_KEY]: n });
}

async function getLockoutUntil() {
  const r = await chrome.storage.local.get(LOCKOUT_KEY);
  return r[LOCKOUT_KEY] || 0;
}

async function setLockoutUntil(ts) {
  await chrome.storage.local.set({ [LOCKOUT_KEY]: ts });
}

// One lock for the popup and the service worker, so an account can't be queued
// between the last check and the delete. Not reentrant: never nest calls.
// Keep the name in sync with service-worker.js.
function withStorageLock(fn) {
  return navigator.locks.request("local2fa-storage", fn);
}

// Load + decrypt accounts using in-memory key
async function loadAccounts() {
  if (accountsCache !== null) return accountsCache;
  if (!aesKey) return [];

  const r = await chrome.storage.local.get(ENCRYPTED_KEY);
  const enc = r[ENCRYPTED_KEY];
  if (!enc) {
    accountsCache = [];
    return [];
  }

  // A read failure must never look like an empty list: the next save would
  // overwrite the real data. Let it throw and leave accountsCache null.
  const accounts = await decryptData(aesKey, enc.iv, enc.ciphertext);
  if (!Array.isArray(accounts)) throw new Error("Saved accounts are not readable");
  accountsCache = accounts;
  return accountsCache;
}

// Re-read the stored list: another window may have changed it since it was cached.
// Call inside withStorageLock.
async function refreshAccounts() {
  const r = await chrome.storage.local.get([PIN_HASH_KEY, ENCRYPTED_KEY]);
  if (!aesKey || !r[PIN_HASH_KEY]) throw new Error("Accounts are not loaded");
  accountsCache = null;
  return loadAccounts();
}

function saveAccounts(accounts) {
  return withStorageLock(() => writeAccounts(accounts));
}

// Encrypt + save accounts. Refuses to write unless the stored list was read first.
// Call inside withStorageLock.
async function writeAccounts(accounts) {
  if (!aesKey || accountsCache === null) throw new Error("Accounts are not loaded");
  const enc = await encryptData(aesKey, accounts);
  await chrome.storage.local.set({ [ENCRYPTED_KEY]: enc });
  accountsCache = accounts;
}

// Same name with a different secret is a different account.
// Keep in sync with service-worker.js.
function isSameAccount(a, b) {
  const norm = s => String(s || "").replace(/[\s=]/g, "").toUpperCase();
  return a.issuer === b.issuer && a.label === b.label && norm(a.secret) === norm(b.secret);
}

async function readPending(stored, pinHash) {
  if (!stored) return [];
  // A plain array is what an interrupted PIN change left behind in v1.0.0
  if (Array.isArray(stored)) return stored;
  const pending = await decryptData(await derivePendingKey(pinHash), stored.iv, stored.ciphertext);
  if (!Array.isArray(pending)) throw new Error("Pending accounts are not readable");
  return pending;
}

// Merge pending accounts from service worker (encrypted with pending key).
// Throws if the queue can't be read; the queue is then left in place.
// Call inside withStorageLock.
async function mergePendingAccounts() {
  const r = await chrome.storage.local.get([PENDING_KEY, PIN_HASH_KEY]);
  const stored = r[PENDING_KEY];
  if (!stored) return 0;

  const pending = await readPending(stored, r[PIN_HASH_KEY]);
  const accounts = [...await loadAccounts()];
  let added = 0;
  for (const acc of pending) {
    if (!accounts.some(a => isSameAccount(a, acc))) {
      accounts.push(acc);
      added++;
    }
  }
  if (added > 0) {
    await writeAccounts(accounts);
  }
  await chrome.storage.local.remove(PENDING_KEY);
  return added;
}

// Merge after unlock/setup and tell the user the outcome
async function mergePendingAndNotify() {
  try {
    const added = await withStorageLock(mergePendingAccounts);
    if (added > 0) showToast(`${added} new account(s) added`);
  } catch (err) {
    console.error("Local2FA: pending merge failed:", err);
    showToast("Newly saved accounts could not be read. Nothing was deleted.");
  }
}

// ─── TOTP ────────────────────────────────────────────

function generateTOTP(account) {
  const totp = new OTPAuth.TOTP({
    issuer: account.issuer || "",
    label: account.label || "",
    algorithm: account.algorithm || "SHA1",
    digits: account.digits || 6,
    period: account.period || 30,
    secret: account.secret,
  });
  return totp.generate();
}

function getRemainingSeconds(period = 30) {
  return period - (Math.floor(Date.now() / 1000) % period);
}

function fmtCode(code) {
  const s = String(code).padStart(6, "0");
  return s.slice(0, 3) + " " + s.slice(3);
}

// ─── Keypad ──────────────────────────────────────────

function buildKeypad(containerId) {
  const container = document.getElementById(containerId);
  const keys = ["1","2","3","4","5","6","7","8","9","","0","del"];
  container.innerHTML = keys.map(k => {
    if (k === "") return '<button class="l2-key ghost" data-key=""></button>';
    if (k === "del") return '<button class="l2-key ghost" data-key="del">\u232B</button>';
    return `<button class="l2-key" data-key="${k}">${k}</button>`;
  }).join("");
}

function renderPinDots(containerId, length, maxDots, errorState) {
  const container = document.getElementById(containerId);
  let html = "";
  for (let i = 0; i < maxDots; i++) {
    let cls = "l2-pin-dot";
    if (errorState) cls += " error";
    else if (i < length) cls += " filled";
    html += `<span class="${cls}"></span>`;
  }
  container.innerHTML = html;
}

function updateStrength(length) {
  document.querySelectorAll("#pin-setup-strength span").forEach((bar, i) => {
    bar.classList.toggle("on", i < length);
  });
}

// ─── Init ────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  buildKeypad("keypad-setup");
  buildKeypad("keypad-unlock");
  bindAllEvents();
  init();
});

async function init() {
  const pinHash = await getPinHash();
  if (!pinHash) {
    startPinSetup();
  } else {
    // Always require PIN — no session storage
    startPinUnlock();
  }
}

// ─── PIN Setup ───────────────────────────────────────

function startPinSetup(changing = false) {
  changingPin = changing;
  pinBuffer = "";
  pinSetupFirst = "";
  pinMode = "setup-new";
  showScreen("pinSetup");
  document.getElementById("pin-setup-title").textContent = changing ? "Choose a new PIN" : "Create a PIN";
  document.getElementById("pin-setup-desc").textContent = "Set a 4\u20136 digit PIN to protect your accounts. Never leaves your device.";
  document.getElementById("pin-setup-hint").style.display = "";
  document.getElementById("pin-setup-error").style.display = "none";
  renderPinDots("pin-setup-dots", 0, MAX_PIN_LENGTH, false);
  updateStrength(0);
}

function showPinConfirmStep() {
  pinBuffer = "";
  pinMode = "setup-confirm";
  document.getElementById("pin-setup-title").textContent = "Confirm PIN";
  document.getElementById("pin-setup-desc").textContent = "Enter the same PIN again to confirm.";
  document.getElementById("pin-setup-hint").style.display = "none";
  document.getElementById("pin-setup-error").style.display = "none";
  renderPinDots("pin-setup-dots", 0, MAX_PIN_LENGTH, false);
  updateStrength(0);
}

async function handlePinSetupKey(key) {
  const errorEl = document.getElementById("pin-setup-error");
  if (key === "del") {
    pinBuffer = pinBuffer.slice(0, -1);
    renderPinDots("pin-setup-dots", pinBuffer.length, MAX_PIN_LENGTH, false);
    updateStrength(pinBuffer.length);
    errorEl.style.display = "none";
    return;
  }
  if (pinBuffer.length >= MAX_PIN_LENGTH) return;
  pinBuffer += key;
  renderPinDots("pin-setup-dots", pinBuffer.length, MAX_PIN_LENGTH, false);
  updateStrength(pinBuffer.length);
  if (pinBuffer.length >= MAX_PIN_LENGTH) await submitPinSetup();
}

async function submitPinSetup() {
  const errorEl = document.getElementById("pin-setup-error");
  if (pinBuffer.length < MIN_PIN_LENGTH) {
    errorEl.textContent = "PIN must be at least 4 digits";
    errorEl.style.display = "";
    return;
  }

  if (pinMode === "setup-new") {
    pinSetupFirst = pinBuffer;
    showPinConfirmStep();
  } else if (pinMode === "setup-confirm") {
    if (pinBuffer !== pinSetupFirst) {
      errorEl.textContent = "PINs do not match. Try again.";
      errorEl.style.display = "";
      renderPinDots("pin-setup-dots", pinBuffer.length, MAX_PIN_LENGTH, true);
      setTimeout(() => { pinBuffer = ""; renderPinDots("pin-setup-dots", 0, MAX_PIN_LENGTH, false); }, 600);
      return;
    }

    const newPin = pinBuffer;
    pinMode = "setup-saving"; // ignore a second submit while keys are derived
    try {
      await savePin(newPin);
    } catch (err) {
      console.error("Local2FA: PIN setup failed:", err);
      startPinSetup(changingPin);
      errorEl.textContent = changingPin
        ? "PIN not changed. Your old PIN and accounts are intact."
        : "Could not save PIN. Try again.";
      errorEl.style.display = "";
      return;
    }

    showScreen("accounts");
    startAccountView();
    if (changingPin) showToast("PIN changed");
    else await mergePendingAndNotify();
    renderAccounts();
  }
}

// Store a new PIN. On PIN change the accounts are re-encrypted in memory and
// everything is replaced in one write, so closing midway keeps the old PIN valid.
async function savePin(pin) {
  const pinHashSalt = generateSalt();
  const encSalt = generateSalt();
  const hash = await hashPinPBKDF2(pin, pinHashSalt);
  const newKey = await deriveAESKey(pin, encSalt);

  let accounts = [];
  await withStorageLock(async () => {
    if (changingPin) {
      // The pending queue is tied to the old PIN hash: merge it while it is readable
      await mergePendingAccounts();
      if (accountsCache === null) throw new Error("Accounts are not loaded");
      accounts = accountsCache;
    }

    const enc = await encryptData(newKey, accounts);
    await chrome.storage.local.set({
      [PIN_HASH_KEY]: hash,
      [PIN_HASH_SALT_KEY]: pinHashSalt,
      [SALT_KEY]: encSalt,
      [ENCRYPTED_KEY]: enc,
    });
  });
  aesKey = newKey;
  accountsCache = accounts;
  currentPin = pin;
}

// ─── PIN Unlock ──────────────────────────────────────

let lockoutInterval = null;

function startPinUnlock() {
  pinBuffer = "";
  pinMode = "unlock";
  showScreen("pinUnlock");
  document.getElementById("pin-unlock-error").style.display = "none";
  renderPinDots("pin-unlock-dots", 0, MAX_PIN_LENGTH, false);
  setKeypadEnabled("keypad-unlock", true);
  checkLockoutState();
}

async function checkLockoutState() {
  const lockoutUntil = await getLockoutUntil();
  if (lockoutUntil > Date.now()) showLockoutBanner(lockoutUntil);
  else hideLockoutBanner();
}

function showLockoutBanner(until) {
  document.getElementById("lockout-banner").style.display = "";
  setKeypadEnabled("keypad-unlock", false);
  renderPinDots("pin-unlock-dots", MAX_PIN_LENGTH, MAX_PIN_LENGTH, true);
  if (lockoutInterval) clearInterval(lockoutInterval);
  lockoutInterval = setInterval(() => {
    const remaining = Math.max(0, Math.ceil((until - Date.now()) / 1000));
    document.getElementById("lockout-timer").textContent = "00:" + String(remaining).padStart(2, "0");
    if (remaining <= 0) { clearInterval(lockoutInterval); hideLockoutBanner(); }
  }, 500);
}

function hideLockoutBanner() {
  document.getElementById("lockout-banner").style.display = "none";
  setKeypadEnabled("keypad-unlock", true);
  pinBuffer = "";
  renderPinDots("pin-unlock-dots", 0, MAX_PIN_LENGTH, false);
}

function setKeypadEnabled(id, enabled) {
  const el = document.getElementById(id);
  el.style.opacity = enabled ? "1" : "0.4";
  el.style.pointerEvents = enabled ? "" : "none";
}

async function handlePinUnlockKey(key) {
  const errorEl = document.getElementById("pin-unlock-error");
  const lockoutUntil = await getLockoutUntil();
  if (lockoutUntil > Date.now()) return;

  if (key === "del") {
    pinBuffer = pinBuffer.slice(0, -1);
    renderPinDots("pin-unlock-dots", pinBuffer.length, MAX_PIN_LENGTH, false);
    errorEl.style.display = "none";
    return;
  }
  if (pinBuffer.length >= MAX_PIN_LENGTH) return;
  pinBuffer += key;
  renderPinDots("pin-unlock-dots", pinBuffer.length, MAX_PIN_LENGTH, false);
  if (pinBuffer.length >= MAX_PIN_LENGTH) await submitPinUnlock();
}

async function submitPinUnlock() {
  const errorEl = document.getElementById("pin-unlock-error");
  const pin = pinBuffer; // keys pressed while hashing must not change it
  if (pin.length < MIN_PIN_LENGTH) return;

  const stored = await getPinHash();
  if (!stored) return;
  const inputHash = await hashPinPBKDF2(pin, stored.salt);

  if (inputHash === stored.hash) {
    await setFailedAttempts(0);

    // Derive AES key and decrypt
    try {
      const saltResult = await chrome.storage.local.get(SALT_KEY);
      aesKey = await deriveAESKey(pin, saltResult[SALT_KEY]);
      await loadAccounts();
    } catch (err) {
      console.error("Local2FA: accounts could not be read:", err);
      aesKey = null;
      accountsCache = null;
      pinBuffer = "";
      renderPinDots("pin-unlock-dots", 0, MAX_PIN_LENGTH, false);
      errorEl.textContent = "PIN is correct, but saved accounts could not be read. Nothing was changed.";
      errorEl.style.display = "";
      return;
    }
    currentPin = pin;

    showScreen("accounts");
    startAccountView();
    await mergePendingAndNotify();
    renderAccounts();
  } else {
    let attempts = await getFailedAttempts();
    attempts++;
    await setFailedAttempts(attempts);
    renderPinDots("pin-unlock-dots", pinBuffer.length, MAX_PIN_LENGTH, true);

    if (attempts >= MAX_ATTEMPTS) {
      await setLockoutUntil(Date.now() + LOCKOUT_DURATION);
      await setFailedAttempts(0);
      showLockoutBanner(Date.now() + LOCKOUT_DURATION);
    } else {
      errorEl.textContent = `Wrong PIN (${MAX_ATTEMPTS - attempts} left)`;
      errorEl.style.display = "";
      setTimeout(() => { pinBuffer = ""; renderPinDots("pin-unlock-dots", 0, MAX_PIN_LENGTH, false); }, 400);
    }
    setTimeout(() => { pinBuffer = ""; }, 400);
  }
}

// ─── Account View ────────────────────────────────────

let lastRenderedHash = "";

function startAccountView() {
  lastRenderedHash = "";
  searchQuery = "";
  const si = document.getElementById("search-input");
  if (si) si.value = "";
  renderAccounts();
  updateFooterTimer();
  if (updateInterval) clearInterval(updateInterval);
  updateInterval = setInterval(() => { renderAccounts(); updateFooterTimer(); }, 1000);
}

async function renderAccounts() {
  const accounts = accountsCache || [];
  const list = document.getElementById("accounts-list");
  const empty = document.getElementById("empty-state");

  let filtered = accounts;
  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    filtered = accounts.filter(a =>
      (a.issuer || "").toLowerCase().includes(q) ||
      (a.label || "").toLowerCase().includes(q)
    );
  }

  if (accounts.length === 0) {
    list.innerHTML = "";
    list.style.display = "none";
    empty.classList.remove("hidden");
    document.getElementById("footer-count").textContent = "Local \u00b7 0 accounts";
    document.getElementById("footer-timer").textContent = "";
    return;
  }

  empty.classList.add("hidden");
  list.style.display = "";
  document.getElementById("footer-count").textContent = `Local \u00b7 ${accounts.length} accounts`;

  const remaining = getRemainingSeconds();
  const progress = remaining / 30;
  const currentHash = filtered.length + "-" + remaining + "-" + searchQuery;

  if (currentHash === lastRenderedHash && list.children.length === filtered.length) {
    list.querySelectorAll(".l2-row").forEach(row => {
      const idx = parseInt(row.dataset.index);
      const acc = accounts[idx];
      if (!acc) return;
      const codeEl = row.querySelector(".l2-code");
      codeEl.textContent = fmtCode(generateTOTP(acc));
      const warn = remaining < 8;
      codeEl.classList.toggle("warn", warn);
      updateRing(row.querySelector(".l2-ring"), progress, warn);
    });
    return;
  }
  lastRenderedHash = currentHash;

  list.innerHTML = filtered.map(acc => {
    const realIdx = accounts.indexOf(acc);
    const code = generateTOTP(acc);
    const warn = remaining < 8;
    const issuerIdx = hashStr(acc.issuer || "X") % ISSUER_COLORS.length;
    const [c1, c2] = ISSUER_COLORS[issuerIdx];
    const initial = (acc.issuer || "?").trim().charAt(0).toUpperCase();
    const r = 9;
    const c = 2 * Math.PI * r;
    const offset = c * (1 - progress);

    // Favicon or gradient avatar
    const domain = getIssuerDomain(acc.issuer);
    const avatarHtml = domain
      ? `<div class="l2-issuer" style="background:linear-gradient(135deg,${c1},${c2});overflow:hidden;">
           <img src="${getFaviconUrl(domain)}" width="20" height="20" style="border-radius:2px;"
                onerror="this.style.display='none';this.nextElementSibling.style.display=''">
           <span style="display:none">${escapeHtml(initial)}</span>
         </div>`
      : `<div class="l2-issuer" style="background:linear-gradient(135deg,${c1},${c2})">${escapeHtml(initial)}</div>`;

    return `
      <div class="l2-row" data-index="${realIdx}">
        ${avatarHtml}
        <div class="l2-row-meta">
          <div class="l2-row-issuer">${escapeHtml(acc.issuer || "Unknown")}</div>
          <div class="l2-row-label">${escapeHtml(acc.label)}</div>
        </div>
        <div class="l2-code${warn ? " warn" : ""}">${fmtCode(code)}</div>
        <div class="l2-ring${warn ? " warn" : ""}">
          <svg width="22" height="22" viewBox="0 0 22 22">
            <circle class="track" cx="11" cy="11" r="${r}"/>
            <circle class="progress" cx="11" cy="11" r="${r}"
              stroke-dasharray="${c}" stroke-dashoffset="${offset}" stroke-linecap="round"/>
          </svg>
        </div>
      </div>`;
  }).join("");
}

function updateRing(ringEl, progress, warn) {
  if (!ringEl) return;
  const r = 9, c = 2 * Math.PI * r, offset = c * (1 - progress);
  const p = ringEl.querySelector(".progress");
  if (p) p.setAttribute("stroke-dashoffset", offset);
  ringEl.classList.toggle("warn", warn);
}

function updateFooterTimer() {
  const remaining = getRemainingSeconds();
  const el = document.getElementById("footer-timer");
  if (el) el.textContent = `New code 0:${String(remaining).padStart(2, "0")}`;
}

// ─── Edit Modal ──────────────────────────────────────

function buildOtpauthUri(acc) {
  const issuer = acc.issuer || "";
  const label = issuer ? `${issuer}:${acc.label}` : acc.label;
  const params = new URLSearchParams({
    secret: acc.secret,
    issuer,
    algorithm: acc.algorithm || "SHA1",
    digits: String(acc.digits || 6),
    period: String(acc.period || 30),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params}`;
}

function generateQRCodeSVG(text) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const moduleCount = qr.getModuleCount();
  const cellSize = 4;
  const size = moduleCount * cellSize;
  let svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">`;
  svg += `<rect width="${size}" height="${size}" fill="#ffffff" rx="4"/>`;
  for (let row = 0; row < moduleCount; row++) {
    for (let col = 0; col < moduleCount; col++) {
      if (qr.isDark(row, col)) {
        svg += `<rect x="${col * cellSize}" y="${row * cellSize}" width="${cellSize}" height="${cellSize}" fill="#000000"/>`;
      }
    }
  }
  svg += "</svg>";
  return svg;
}

function showEditModal(index) {
  const accounts = accountsCache || [];
  const acc = accounts[index];
  if (!acc) return;

  const existing = document.getElementById("edit-overlay");
  if (existing) existing.remove();

  const otpauthUri = buildOtpauthUri(acc);
  const qrSvg = generateQRCodeSVG(otpauthUri);

  const overlay = document.createElement("div");
  overlay.id = "edit-overlay";
  overlay.className = "import-overlay";
  overlay.innerHTML = `
    <div class="import-panel" style="max-height:460px;overflow-y:auto;">
      <h3>Edit account</h3>

      <div id="edit-qr" style="display:flex;justify-content:center;padding:12px 0;background:#fff;border-radius:8px;margin-bottom:12px;">
        ${qrSvg}
      </div>
      <p style="text-align:center;font-size:10px;color:var(--text-3);margin-bottom:12px;">Scan with phone authenticator to transfer</p>

      <div style="margin-bottom:10px;">
        <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Issuer</label>
        <input id="edit-issuer" value="${escapeAttr(acc.issuer || "")}" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 10px;font-size:13px;outline:none;">
      </div>
      <div style="margin-bottom:10px;">
        <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Label</label>
        <input id="edit-label" value="${escapeAttr(acc.label || "")}" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 10px;font-size:13px;outline:none;">
      </div>
      <div class="import-actions">
        <button class="l2-btn l2-btn-ghost" id="edit-cancel">Cancel</button>
        <button class="l2-btn l2-btn-primary" id="edit-save">Save</button>
      </div>
      <button id="edit-delete" style="width:100%;margin-top:8px;padding:8px;background:var(--danger-soft);color:var(--danger);border:1px solid rgba(248,113,113,0.25);border-radius:6px;font-size:12px;cursor:pointer;">Delete account</button>
    </div>
  `;
  document.body.appendChild(overlay);

  document.getElementById("edit-cancel").addEventListener("click", () => overlay.remove());

  document.getElementById("edit-save").addEventListener("click", async () => {
    const newIssuer = document.getElementById("edit-issuer").value.trim();
    const newLabel = document.getElementById("edit-label").value.trim();
    if (!newLabel) return;
    accounts[index].issuer = newIssuer;
    accounts[index].label = newLabel;
    await saveAccounts(accounts);
    lastRenderedHash = "";
    renderAccounts();
    overlay.remove();
    showToast("Account updated");
  });

  document.getElementById("edit-delete").addEventListener("click", async () => {
    if (confirm(`Delete ${acc.issuer}: ${acc.label}?`)) {
      accounts.splice(index, 1);
      await saveAccounts(accounts);
      lastRenderedHash = "";
      renderAccounts();
      overlay.remove();
      showToast("Account deleted");
    }
  });
}

// ─── Add Account Modal ───────────────────────────────

function showAddModal() {
  const existing = document.getElementById("add-overlay");
  if (existing) existing.remove();

  const overlay = document.createElement("div");
  overlay.id = "add-overlay";
  overlay.className = "import-overlay";
  overlay.innerHTML = `
    <div class="import-panel" style="max-height:420px;overflow-y:auto;">
      <h3>Add account manually</h3>
      <div style="margin-bottom:10px;">
        <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Issuer (service name)</label>
        <input id="add-issuer" placeholder="e.g. GitHub, Google" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 10px;font-size:13px;outline:none;">
      </div>
      <div style="margin-bottom:10px;">
        <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Label (email or username)</label>
        <input id="add-label" placeholder="e.g. user@gmail.com" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 10px;font-size:13px;outline:none;">
      </div>
      <div style="margin-bottom:10px;">
        <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Secret key</label>
        <input id="add-secret" placeholder="e.g. JBSWY3DPEHPK3PXP" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 10px;font-size:13px;font-family:var(--font-mono);text-transform:uppercase;outline:none;" spellcheck="false" autocomplete="off">
      </div>
      <details style="margin-bottom:12px;">
        <summary style="font-size:11px;color:var(--text-3);cursor:pointer;">Advanced options</summary>
        <div style="margin-top:8px;display:flex;gap:8px;">
          <div style="flex:1;">
            <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Digits</label>
            <select id="add-digits" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 6px;font-size:13px;outline:none;">
              <option value="6" selected>6</option>
              <option value="8">8</option>
            </select>
          </div>
          <div style="flex:1;">
            <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Period</label>
            <select id="add-period" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 6px;font-size:13px;outline:none;">
              <option value="30" selected>30s</option>
              <option value="60">60s</option>
            </select>
          </div>
          <div style="flex:1;">
            <label style="display:block;margin-bottom:4px;font-size:11px;color:var(--text-2);">Algorithm</label>
            <select id="add-algorithm" style="width:100%;height:32px;background:var(--bg-2);border:1px solid var(--border-1);border-radius:6px;color:var(--text-1);padding:0 6px;font-size:13px;outline:none;">
              <option value="SHA1" selected>SHA1</option>
              <option value="SHA256">SHA256</option>
              <option value="SHA512">SHA512</option>
            </select>
          </div>
        </div>
      </details>
      <p id="add-error" style="font-size:11px;color:var(--danger);display:none;margin-bottom:8px;"></p>
      <div class="import-actions">
        <button class="l2-btn l2-btn-ghost" id="add-cancel">Cancel</button>
        <button class="l2-btn l2-btn-primary" id="add-save">Add</button>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);

  document.getElementById("add-cancel").addEventListener("click", () => overlay.remove());

  document.getElementById("add-save").addEventListener("click", async () => {
    const errorEl = document.getElementById("add-error");
    const issuer = document.getElementById("add-issuer").value.trim();
    const label = document.getElementById("add-label").value.trim();
    const secret = document.getElementById("add-secret").value.trim().replace(/\s/g, "").toUpperCase();
    const digits = parseInt(document.getElementById("add-digits").value, 10);
    const period = parseInt(document.getElementById("add-period").value, 10);
    const algorithm = document.getElementById("add-algorithm").value;

    if (!secret) {
      errorEl.textContent = "Secret key is required";
      errorEl.style.display = "";
      return;
    }

    // Validate base32
    if (!/^[A-Z2-7]+=*$/.test(secret)) {
      errorEl.textContent = "Invalid secret key (must be base32)";
      errorEl.style.display = "";
      return;
    }

    // Test TOTP generation
    try {
      const testAcc = { secret, algorithm, digits, period, issuer, label };
      generateTOTP(testAcc);
    } catch {
      errorEl.textContent = "Invalid secret key — could not generate code";
      errorEl.style.display = "";
      return;
    }

    const account = {
      issuer,
      label: label || issuer || "Account",
      secret,
      algorithm,
      digits,
      period,
      createdAt: Date.now(),
    };
    const accounts = accountsCache || [];
    if (accounts.some(a => isSameAccount(a, account))) {
      errorEl.textContent = "This account already exists";
      errorEl.style.display = "";
      return;
    }

    accounts.push(account);

    await saveAccounts(accounts);
    lastRenderedHash = "";
    renderAccounts();
    overlay.remove();
    showToast("Account added");
  });
}

// ─── Events ──────────────────────────────────────────

function bindAllEvents() {
  // Keypad — setup
  document.getElementById("keypad-setup").addEventListener("click", e => {
    const btn = e.target.closest(".l2-key");
    if (!btn || btn.dataset.key === "") return;
    handlePinSetupKey(btn.dataset.key);
  });

  // Keypad — unlock
  document.getElementById("keypad-unlock").addEventListener("click", e => {
    const btn = e.target.closest(".l2-key");
    if (!btn || btn.dataset.key === "") return;
    handlePinUnlockKey(btn.dataset.key);
  });

  // Physical keyboard PIN input
  document.addEventListener("keydown", e => {
    // Skip if overlay open
    const editOverlay = document.getElementById("edit-overlay");
    if (editOverlay) return;
    const importOverlay = document.getElementById("import-overlay");
    if (importOverlay && !importOverlay.classList.contains("hidden")) return;
    if (backupFlow) return;
    // Skip if search focused
    if (document.activeElement && document.activeElement.id === "search-input") return;

    const active = Object.entries(screens).find(([, el]) => !el.classList.contains("hidden"));
    if (!active) return;
    const [name] = active;

    if (name === "pinSetup") {
      if (/^\d$/.test(e.key)) handlePinSetupKey(e.key);
      else if (e.key === "Backspace") handlePinSetupKey("del");
      else if (e.key === "Enter") submitPinSetup();
    } else if (name === "pinUnlock") {
      if (/^\d$/.test(e.key)) handlePinUnlockKey(e.key);
      else if (e.key === "Backspace") handlePinUnlockKey("del");
      else if (e.key === "Enter") submitPinUnlock();
    }
  });

  // Forgot PIN
  document.getElementById("btn-forgot").addEventListener("click", startForgotPin);

  // Backup required before a bulk delete
  document.getElementById("btn-backup-save").addEventListener("click", handleBackupSave);
  document.getElementById("btn-backup-check").addEventListener("click", () => document.getElementById("backup-file").click());
  document.getElementById("backup-file").addEventListener("change", handleBackupFileSelect);
  document.getElementById("btn-backup-cancel").addEventListener("click", closeBackupFlow);
  document.getElementById("btn-backup-confirm").addEventListener("click", handleBackupConfirm);

  // Restore an encrypted backup
  document.getElementById("btn-restore-confirm").addEventListener("click", handleRestoreConfirm);
  document.getElementById("btn-restore-cancel").addEventListener("click", closeRestore);

  // Add account manually
  document.getElementById("btn-add").addEventListener("click", () => showAddModal());

  // Settings
  document.getElementById("btn-settings").addEventListener("click", () => {
    if (updateInterval) clearInterval(updateInterval);
    showScreen("settings");
  });

  // Back
  document.getElementById("btn-back").addEventListener("click", () => {
    showScreen("accounts");
    startAccountView();
  });

  // Account list — click to copy
  document.getElementById("accounts-list").addEventListener("click", e => {
    const row = e.target.closest(".l2-row");
    if (!row) return;
    const idx = parseInt(row.dataset.index);
    const accounts = accountsCache || [];
    if (accounts[idx]) {
      copyToClipboard(generateTOTP(accounts[idx]));
    }
  });

  // Account list — right-click to edit
  document.getElementById("accounts-list").addEventListener("contextmenu", e => {
    e.preventDefault();
    const row = e.target.closest(".l2-row");
    if (!row) return;
    showEditModal(parseInt(row.dataset.index));
  });

  // Search
  document.getElementById("search-input").addEventListener("input", e => {
    searchQuery = e.target.value;
    lastRenderedHash = "";
    renderAccounts();
  });

  // Export
  document.getElementById("btn-export").addEventListener("click", handleExport);

  // Import
  document.getElementById("btn-import").addEventListener("click", () => document.getElementById("import-file").click());
  document.getElementById("import-file").addEventListener("change", handleImportFileSelect);
  document.getElementById("btn-import-confirm").addEventListener("click", handleImportConfirm);
  document.getElementById("btn-import-cancel").addEventListener("click", () => {
    document.getElementById("import-overlay").classList.add("hidden");
    pendingImportData = null;
  });

  // Change PIN
  // Nothing is touched on disk until the new PIN is confirmed (see savePin)
  document.getElementById("btn-change-pin").addEventListener("click", () => startPinSetup(true));

  // Lock
  document.getElementById("btn-lock").addEventListener("click", () => {
    aesKey = null;
    accountsCache = null;
    currentPin = "";
    if (updateInterval) clearInterval(updateInterval);
    startPinUnlock();
  });
}

// ─── Clipboard & Toast ──────────────────────────────

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  showToast("Code copied", fmtCode(text));
}

function showToast(msg, detail) {
  const toast = document.getElementById("toast");
  const textEl = document.getElementById("toast-text");
  textEl.innerHTML = escapeHtml(msg);
  if (detail) {
    textEl.innerHTML += ` <span style="font-family:var(--font-mono);color:#71717a;margin-left:4px">${escapeHtml(detail)}</span>`;
  }
  toast.classList.add("show");
  setTimeout(() => toast.classList.remove("show"), 2000);
}

// ─── Settings Handlers ──────────────────────────────

function showSettingsStatus(msg) {
  const el = document.getElementById("settings-status");
  const text = document.getElementById("settings-status-text");
  text.textContent = msg;
  el.style.display = "";
  setTimeout(() => { el.style.display = "none"; }, 3000);
}

function downloadJson(data, name) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${name}-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function accountsBackup() {
  return { accounts: accountsCache || [], version: 1 };
}

async function handleExport() {
  downloadJson(accountsBackup(), "local2fa-backup");
  showSettingsStatus("Exported. File is not encrypted, keep it safe");
}

async function handleImportFileSelect(e) {
  const file = e.target.files[0];
  if (!file) return;
  e.target.value = "";
  let data;
  try {
    data = JSON.parse(await file.text());
  } catch {
    showSettingsStatus("Failed to parse JSON");
    return;
  }
  if (data?.type === ENCRYPTED_BACKUP_TYPE && data.data) {
    pendingRestore = data.data;
    document.getElementById("restore-pin").value = "";
    document.getElementById("restore-error").textContent = "";
    document.getElementById("restore-overlay").classList.remove("hidden");
  } else if (Array.isArray(data?.accounts)) {
    showImportOverlay(data);
  } else {
    showSettingsStatus("Invalid file format");
  }
}

function showImportOverlay(data, note = "") {
  pendingImportData = data;
  document.getElementById("import-count").textContent = `Found ${data.accounts.length} accounts.${note}`;
  document.getElementById("import-overlay").classList.remove("hidden");
}

async function handleImportConfirm() {
  if (!pendingImportData) return;
  const mode = document.querySelector('input[name="import-mode"]:checked').value;
  const imported = pendingImportData.accounts;
  try {
    await withStorageLock(async () => {
      const accounts = [...await refreshAccounts()];
      if (mode === "replace" && accounts.length > 0) {
        startReplace(imported);
        return;
      }
      for (const acc of imported) {
        if (!accounts.some(a => isSameAccount(a, acc))) accounts.push(acc);
      }
      await finishImport(accounts);
    });
    document.getElementById("import-overlay").classList.add("hidden");
    pendingImportData = null;
  } catch (err) {
    showSettingsStatus("Import failed: " + err.message);
  }
}

// Call inside withStorageLock
async function finishImport(accounts) {
  await writeAccounts(accounts);
  lastRenderedHash = "";
  showSettingsStatus(`Imported. ${accounts.length} accounts total`);
}

// ─── Backup before bulk delete ──────────────────────
// A download click does not prove that a file was saved, so the user picks the
// saved file again and it must match what is about to be deleted.

const ENCRYPTED_BACKUP_TYPE = "local2fa-encrypted-backup";
const ENCRYPTED_BACKUP_KEYS = [PIN_HASH_KEY, PIN_HASH_SALT_KEY, SALT_KEY, ENCRYPTED_KEY, PENDING_KEY];

// The stored record as is: the PIN is unknown, so nothing can be decrypted here
async function encryptedBackup() {
  const stored = await chrome.storage.local.get(ENCRYPTED_BACKUP_KEYS);
  const data = {};
  for (const k of ENCRYPTED_BACKUP_KEYS) if (k in stored) data[k] = stored[k];
  return { type: ENCRYPTED_BACKUP_TYPE, version: 1, data };
}

function startReplace(imported) {
  let count = 0;
  openBackupFlow({
    // Read on every check, so the count shown is always the count deleted
    text: () => {
      if (accountsCache) count = accountsCache.length; // null: the last read failed
      return {
        title: `Replace ${count} account(s)?`,
        desc: `This deletes the ${count} account(s) you have now and imports ${imported.length} from the file. Save a backup first.`,
        action: `Delete ${count} and import`,
      };
    },
    warning: "The backup is NOT encrypted. Anyone with this file can generate your codes. Keep it somewhere safe.",
    fileName: "local2fa-backup",
    snapshot: async () => {
      await refreshAccounts();
      return accountsBackup();
    },
    run: () => finishImport(imported),
  });
}

function startForgotPin() {
  openBackupFlow({
    text: () => ({
      title: "Forgot PIN",
      desc: "This erases all saved accounts and the PIN. Save an encrypted backup first. If you remember the old PIN later, restore it from Settings \u2192 Import JSON.",
      action: "Erase everything",
    }),
    warning: "Keep this file private. A short PIN can be guessed by someone who has the file.",
    fileName: "local2fa-encrypted-backup",
    snapshot: encryptedBackup,
    run: async () => {
      await chrome.storage.local.clear();
      accountsCache = null;
      aesKey = null;
      currentPin = "";
      startPinSetup();
    },
  });
}

function openBackupFlow(flow) {
  backupFlow = flow;
  document.getElementById("backup-warning").textContent = flow.warning;
  setBackupChecked(null, "");
  document.getElementById("backup-overlay").classList.remove("hidden");
}

function closeBackupFlow() {
  backupFlow = null;
  document.getElementById("backup-overlay").classList.add("hidden");
}

// checked: JSON of the backup confirmed to be on disk, or null
function setBackupChecked(checked, msg) {
  backupFlow.checked = checked;
  const { title, desc, action } = backupFlow.text();
  document.getElementById("backup-title").textContent = title;
  document.getElementById("backup-desc").textContent = desc;
  document.getElementById("btn-backup-confirm").textContent = action;
  document.getElementById("btn-backup-confirm").disabled = !checked;
  const status = document.getElementById("backup-status");
  status.textContent = msg;
  status.style.color = checked ? "var(--success)" : "var(--danger)";
}

async function handleBackupSave() {
  const flow = backupFlow;
  if (!flow) return;
  try {
    downloadJson(await withStorageLock(flow.snapshot), flow.fileName);
  } catch (err) {
    if (flow === backupFlow) setBackupChecked(null, "Backup failed. Nothing was deleted.");
  }
}

async function handleBackupFileSelect(e) {
  const flow = backupFlow;
  const file = e.target.files[0];
  if (!flow || !file) return;
  e.target.value = "";
  let checked = null;
  try {
    const saved = JSON.stringify(JSON.parse(await file.text()));
    if (saved === JSON.stringify(await withStorageLock(flow.snapshot))) checked = saved;
  } catch { /* unreadable file: not a backup */ }
  if (flow !== backupFlow) return; // cancelled meanwhile
  setBackupChecked(checked, checked
    ? "Backup checked."
    : "This file does not match your current accounts. Save the backup again.");
}

async function handleBackupConfirm() {
  const flow = backupFlow;
  if (!flow || !flow.checked || flow.running) return;
  flow.running = true;
  try {
    // Check and delete under one lock: nothing can be saved in between
    await withStorageLock(async () => {
      const current = JSON.stringify(await flow.snapshot());
      if (flow !== backupFlow) return;
      if (current !== flow.checked) {
        setBackupChecked(null, "Accounts changed after the backup. Save it again.");
        return;
      }
      await flow.run();
      closeBackupFlow();
    });
  } catch (err) {
    console.error("Local2FA: bulk delete failed:", err);
    if (flow === backupFlow) setBackupChecked(null, "Something went wrong. Keep your backup and try again.");
  } finally {
    flow.running = false;
  }
}

// ─── Restore encrypted backup ───────────────────────

function closeRestore() {
  pendingRestore = null;
  document.getElementById("restore-pin").value = "";
  document.getElementById("restore-overlay").classList.add("hidden");
}

// Decrypts with the old PIN, then continues as a normal import under the current PIN
async function handleRestoreConfirm() {
  const backup = pendingRestore;
  if (!backup) return;
  const errorEl = document.getElementById("restore-error");
  const pin = document.getElementById("restore-pin").value;
  errorEl.textContent = "";
  try {
    if (await hashPinPBKDF2(pin, backup[PIN_HASH_SALT_KEY]) !== backup[PIN_HASH_KEY]) {
      if (backup === pendingRestore) errorEl.textContent = "Wrong PIN for this backup";
      return;
    }
    const enc = backup[ENCRYPTED_KEY];
    const accounts = enc
      ? await decryptData(await deriveAESKey(pin, backup[SALT_KEY]), enc.iv, enc.ciphertext)
      : [];
    if (!Array.isArray(accounts)) throw new Error("Accounts are not readable");

    // An unreadable queue must not block the main list, but the user is told
    let note = "";
    try {
      for (const acc of await readPending(backup[PENDING_KEY], backup[PIN_HASH_KEY])) {
        if (!accounts.some(a => isSameAccount(a, acc))) accounts.push(acc);
      }
    } catch {
      note = " Some newly saved accounts in this backup could not be read. Keep the file.";
    }
    if (backup !== pendingRestore) return; // cancelled meanwhile
    closeRestore();
    showImportOverlay({ accounts }, note);
  } catch (err) {
    console.error("Local2FA: restore failed:", err);
    if (backup === pendingRestore) errorEl.textContent = "This backup could not be read. Nothing was changed.";
  }
}

// ─── Util ────────────────────────────────────────────

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function escapeAttr(str) {
  return str.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
