// Vault format, stamps, edits and merge (design §5, §8.1). Pure functions:
// nothing here mutates its input, reads the clock or touches storage.
import { fail } from "./bytes.js";

const TRASH_MS = 30 * 24 * 60 * 60 * 1000;
const STAMP = /^[0-9a-f]{12}-[0-9a-f]{4}-[A-Za-z0-9_-]+$/;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

// --- Stamps: <ms, 12 hex>-<counter, 4 hex>-<deviceId>, compared as text ---

export function makeStamp(ms, counter, deviceId) {
  const stamp = `${ms.toString(16).padStart(12, "0")}-${counter.toString(16).padStart(4, "0")}-${deviceId}`;
  return STAMP.test(stamp) ? stamp : fail("bad-stamp");
}

const stampMs = stamp => parseInt(stamp.slice(0, 12), 16);
const later = (a, b) => ((a ?? "") >= (b ?? "") ? a : b) ?? null;

// Always greater than every stamp in the vault, even if the clock is behind
export function nextStamp(vault, deviceId, now) {
  let last = null;
  for (const a of Object.values(vault.accounts)) {
    last = [a.issuer[1], a.label[1], a.restored, a.purge, a.del?.ts, a.del?.seen].reduce(later, last);
  }
  for (const entry of Object.values(vault.deviceNames)) last = later(last, entry[1]);
  if (!last || now > stampMs(last)) return makeStamp(now, 0, deviceId);
  const counter = parseInt(last.slice(13, 17), 16) + 1;
  return counter > 0xffff ? makeStamp(stampMs(last) + 1, 0, deviceId) : makeStamp(stampMs(last), counter, deviceId);
}

// --- Format ---

export const emptyVault = () => ({ v: 1, accounts: {}, deviceNames: {} });

const lastChange = a => [a.issuer[1], a.label[1], a.restored].reduce(later);
const isPurged = a => a.purge !== null && a.purge >= lastChange(a);
export const isAlive = a => !a.del || lastChange(a) > a.del.seen;

// Returns the vault if it is well formed, throws otherwise
export function checkVault(vault) {
  if (vault?.v !== 1) fail("unsupported-version");
  const isObject = x => x !== null && typeof x === "object" && !Array.isArray(x);
  const isStamp = x => typeof x === "string" && STAMP.test(x);
  const isEntry = x => Array.isArray(x) && typeof x[0] === "string" && isStamp(x[1]);
  const ok = isObject(vault.accounts) && isObject(vault.deviceNames) &&
    Object.values(vault.deviceNames).every(isEntry) &&
    Object.entries(vault.accounts).every(([id, a]) =>
      UUID.test(id) && isObject(a) && isEntry(a.issuer) && isEntry(a.label) && isStamp(a.restored) &&
      (a.del === null || (isObject(a.del) && isStamp(a.del.ts) && isStamp(a.del.seen))) &&
      // Only a deleted account can be purged. Merging keeps this true, so a
      // missing key always means deleted and purged, never a living account.
      (a.purge === null || (isStamp(a.purge) && a.del !== null && a.del.seen >= a.purge)) &&
      (a.otp === null ? isPurged(a) : isObject(a.otp) && typeof a.otp.secret === "string" && normalizeSecret(a.otp.secret) !== ""));
  return ok ? vault : fail("bad-vault");
}

// --- Merge ---

const sortKeys = (_, v) =>
  v && typeof v === "object" && !Array.isArray(v)
    ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)))
    : v;
const text = v => JSON.stringify(v, sortKeys) ?? "";

// Order-independent choice where no stamp decides (ties, unknown fields)
const pick = (a, b) => (text(a) >= text(b) ? a : b);
const pickEntry = (a, b) => (a[1] === b[1] ? pick(a, b) : a[1] > b[1] ? a : b);

// Union of keys; `rule` merges the values present on both sides
function mergeObject(a, b, rule) {
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
  return Object.fromEntries(keys.map(k => [
    k,
    !Object.hasOwn(b, k) ? a[k] : !Object.hasOwn(a, k) ? b[k] : rule(k, a[k], b[k]),
  ]));
}

const mergeDel = (a, b) => (a && b ? mergeObject(a, b, (k, x, y) => (k === "ts" || k === "seen" ? later(x, y) : pick(x, y))) : a ?? b);

const FIELDS = {
  issuer: pickEntry,
  label: pickEntry,
  restored: later,
  purge: later,
  del: mergeDel,
  otp: (a, b) => (a && b ? pick(a, b) : a ?? b),
};

function mergeAccount(a, b) {
  const out = mergeObject(a, b, (k, x, y) => (Object.hasOwn(FIELDS, k) ? FIELDS[k](x, y) : pick(x, y)));
  return isPurged(out) ? { ...out, otp: null } : out;
}

export function mergeVaults(a, b) {
  checkVault(a);
  checkVault(b);
  return checkVault(mergeObject(a, b, (k, x, y) =>
    k === "accounts" ? mergeObject(x, y, (_, m, n) => mergeAccount(m, n))
    : k === "deviceNames" ? mergeObject(x, y, (_, m, n) => pickEntry(m, n))
    : pick(x, y)));
}

// --- Edits. `stamp` comes from nextStamp(vault, deviceId, now) ---

function update(vault, id, allowed, change) {
  const account = Object.hasOwn(vault.accounts, id) ? vault.accounts[id] : fail("no-such-account");
  if (!allowed(account)) fail("not-allowed");
  return { ...vault, accounts: { ...vault.accounts, [id]: { ...account, ...change(account) } } };
}

export const normalizeSecret = s => s.replace(/[\s=]/g, "").toUpperCase();

// id: random UUID. account: { issuer, label, secret, algorithm, digits, period, createdAt }
export function addAccount(vault, id, account, stamp) {
  if (!UUID.test(id) || Object.hasOwn(vault.accounts, id)) fail("bad-account-id");
  const { issuer, label, secret, algorithm = "SHA1", digits = 6, period = 30, createdAt } = account;
  return checkVault({
    ...vault,
    accounts: {
      ...vault.accounts,
      [id]: {
        otp: { secret: normalizeSecret(secret), algorithm, digits, period },
        issuer: [issuer, stamp],
        label: [label, stamp],
        restored: stamp,
        createdAt,
        purge: null,
        del: null,
      },
    },
  });
}

// field: "issuer" or "label"
export function renameAccount(vault, id, field, value, stamp) {
  if (field !== "issuer" && field !== "label") fail("not-allowed");
  return update(vault, id, isAlive, () => ({ [field]: [value, stamp] }));
}

export const deleteAccount = (vault, id, stamp) =>
  update(vault, id, isAlive, a => ({ del: { ...a.del, ts: stamp, seen: lastChange(a) } }));

export const restoreAccount = (vault, id, stamp) =>
  update(vault, id, a => !isAlive(a) && a.otp, () => ({ restored: stamp }));

export const purgeAccount = (vault, id) =>
  update(vault, id, a => !isAlive(a) && a.otp, a => ({ purge: lastChange(a), otp: null }));

// Permanently deletes what has been in the trash for 30 days
export function purgeExpired(vault, now) {
  return Object.entries(vault.accounts)
    .filter(([, a]) => !isAlive(a) && a.otp && now - stampMs(a.del.ts) >= TRASH_MS)
    .reduce((v, [id]) => purgeAccount(v, id), vault);
}

export const setDeviceName = (vault, deviceId, name, stamp) =>
  ({ ...vault, deviceNames: { ...vault.deviceNames, [deviceId]: [name, stamp] } });

// Living accounts as lists of ids: exact duplicates share one row, and an edit
// or delete of the row must be applied to every id in it.
export function accountRows(vault) {
  const rows = new Map();
  for (const [id, a] of Object.entries(vault.accounts)) {
    if (!isAlive(a)) continue;
    const key = text([a.issuer[0], a.label[0], a.otp]);
    rows.set(key, [...(rows.get(key) ?? []), id]);
  }
  return [...rows.values()];
}
