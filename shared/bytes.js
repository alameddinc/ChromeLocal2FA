// Byte helpers. Every binary value in the public API of shared/ is an
// unpadded base64url string, so all records are JSON-safe.

const utf8 = new TextEncoder();

// Errors carry a stable code as their message; the UI maps it to text.
export function fail(code) {
  throw new Error(code);
}

export const toUtf8 = s => utf8.encode(s);
export const fromUtf8 = b => new TextDecoder("utf-8", { fatal: true }).decode(b);

export function b64(bytes) {
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Strict: rejects padding, other alphabets, non-canonical tails, wrong length.
export function unb64(str, length) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) fail("bad-encoding");
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/"));
  const out = Uint8Array.from(bin, ch => ch.charCodeAt(0));
  if (b64(out) !== str || (length !== undefined && out.length !== length)) fail("bad-encoding");
  return out;
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function u32(n) {
  return Uint8Array.of(n >>> 24, n >>> 16, n >>> 8, n);
}

// The "‖" of the design doc: each part is prefixed with its 4-byte
// big-endian length. Strings are UTF-8.
export function join(...parts) {
  return concat(...parts.flatMap(p => {
    const bytes = typeof p === "string" ? toUtf8(p) : p;
    return [u32(bytes.length), bytes];
  }));
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
