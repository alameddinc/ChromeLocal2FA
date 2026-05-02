// chrome.storage.local helpers
// Note: Account CRUD is now handled directly in popup.js with AES-GCM encryption.
// This file provides utility functions for non-encrypted storage keys.

const PIN_HASH_KEY = "local2fa_pin_hash";
const SALT_KEY = "local2fa_salt";
const ENCRYPTED_KEY = "local2fa_encrypted";
const PENDING_KEY = "local2fa_pending";
const LOCKOUT_KEY = "local2fa_lockout";
const FAILED_ATTEMPTS_KEY = "local2fa_failed_attempts";

export async function getPinHash() {
  const r = await chrome.storage.local.get(PIN_HASH_KEY);
  return r[PIN_HASH_KEY] || null;
}

export async function setPinHash(hash) {
  await chrome.storage.local.set({ [PIN_HASH_KEY]: hash });
}

export async function getSalt() {
  const r = await chrome.storage.local.get(SALT_KEY);
  return r[SALT_KEY] || null;
}

export async function setSalt(salt) {
  await chrome.storage.local.set({ [SALT_KEY]: salt });
}

export async function getEncryptedData() {
  const r = await chrome.storage.local.get(ENCRYPTED_KEY);
  return r[ENCRYPTED_KEY] || null;
}

export async function setEncryptedData(data) {
  await chrome.storage.local.set({ [ENCRYPTED_KEY]: data });
}

export async function getPending() {
  const r = await chrome.storage.local.get(PENDING_KEY);
  return r[PENDING_KEY] || [];
}

export async function clearPending() {
  await chrome.storage.local.remove(PENDING_KEY);
}

export async function getFailedAttempts() {
  const r = await chrome.storage.local.get(FAILED_ATTEMPTS_KEY);
  return r[FAILED_ATTEMPTS_KEY] || 0;
}

export async function setFailedAttempts(count) {
  await chrome.storage.local.set({ [FAILED_ATTEMPTS_KEY]: count });
}

export async function getLockoutUntil() {
  const r = await chrome.storage.local.get(LOCKOUT_KEY);
  return r[LOCKOUT_KEY] || 0;
}

export async function setLockoutUntil(timestamp) {
  await chrome.storage.local.set({ [LOCKOUT_KEY]: timestamp });
}

// Export accounts as JSON (called from popup with decrypted data)
export function exportAccountsJSON(accounts) {
  return JSON.stringify({ accounts, version: 1 }, null, 2);
}

// Parse import JSON and validate
export function parseImportJSON(jsonString) {
  const data = JSON.parse(jsonString);
  if (!data.accounts || !Array.isArray(data.accounts)) {
    throw new Error("Invalid import format");
  }
  for (const account of data.accounts) {
    if (!account.secret || !account.label) {
      throw new Error("Invalid account data: missing secret or label");
    }
  }
  return data.accounts;
}
