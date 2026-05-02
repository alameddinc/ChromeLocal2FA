// PIN hashing, key derivation, and AES-GCM encryption using Web Crypto API
// Note: These functions are duplicated in popup.js (inline, no module import in MV3 popup).
// This file serves as the canonical reference.

const PIN_HASH_ITERATIONS = 600000;
const AES_KEY_ITERATIONS = 300000;

// PIN verification: PBKDF2 with dedicated salt (slow hash, brute-force resistant)
export async function hashPinPBKDF2(pin, saltB64) {
  const salt = base64ToArray(saltB64);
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

// Derive AES-GCM key from PIN (separate salt from PIN hash)
export async function deriveKey(pin, encSaltB64) {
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

export function generateSalt() {
  return arrayToBase64(crypto.getRandomValues(new Uint8Array(16)));
}

export async function encrypt(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  return {
    iv: arrayToBase64(iv),
    ciphertext: arrayToBase64(new Uint8Array(ciphertext)),
  };
}

export async function decrypt(key, ivBase64, ciphertextBase64) {
  const iv = base64ToArray(ivBase64);
  const ciphertext = base64ToArray(ciphertextBase64);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return new TextDecoder().decode(decrypted);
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
