// Primitives on Web Crypto (Chrome, Node). Other modules take this object as
// their first argument `c`; mobile passes its own with the same functions
// (expo-crypto + noble, Ed25519 verify with zip215: false).
// Private keys are raw 32-byte values.
import { concat, unb64 } from "./bytes.js";

const subtle = globalThis.crypto.subtle;
const GCM = "AES-GCM";

// RFC 8410 PKCS#8 header that precedes a raw 32-byte private key
const pkcs8 = (oid, priv) =>
  concat(Uint8Array.of(0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, oid, 4, 0x22, 4, 0x20), priv);
const importX = priv => subtle.importKey("pkcs8", pkcs8(0x6e, priv), "X25519", true, ["deriveBits"]);
const importEd = priv => subtle.importKey("pkcs8", pkcs8(0x70, priv), "Ed25519", true, ["sign"]);
const publicOf = async key => unb64((await subtle.exportKey("jwk", key)).x, 32);
const bytes = async promise => new Uint8Array(await promise);

async function derive(name, secret, params, length) {
  const key = await subtle.importKey("raw", secret, name, false, ["deriveBits"]);
  return bytes(subtle.deriveBits({ name, hash: "SHA-256", ...params }, key, length * 8));
}

export const webcrypto = {
  randomBytes: n => globalThis.crypto.getRandomValues(new Uint8Array(n)),
  sha256: data => bytes(subtle.digest("SHA-256", data)),
  async hmac(key, data) {
    const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return bytes(subtle.sign("HMAC", k, data));
  },
  hkdf: (secret, salt, info, length) => derive("HKDF", secret, { salt, info }, length),
  pbkdf2: (secret, salt, iterations, length) => derive("PBKDF2", secret, { salt, iterations }, length),
  async aesSeal(key, iv, aad, data) {
    const k = await subtle.importKey("raw", key, GCM, false, ["encrypt"]);
    return bytes(subtle.encrypt({ name: GCM, iv, additionalData: aad }, k, data));
  },
  async aesOpen(key, iv, aad, data) {
    const k = await subtle.importKey("raw", key, GCM, false, ["decrypt"]);
    return bytes(subtle.decrypt({ name: GCM, iv, additionalData: aad }, k, data));
  },
  x25519Public: async priv => publicOf(await importX(priv)),
  async x25519(priv, pub) {
    const peer = await subtle.importKey("raw", pub, "X25519", false, []);
    return bytes(subtle.deriveBits({ name: "X25519", public: peer }, await importX(priv), 256));
  },
  ed25519Public: async priv => publicOf(await importEd(priv)),
  ed25519Sign: async (priv, data) => bytes(subtle.sign("Ed25519", await importEd(priv), data)),
  async ed25519Verify(pub, sig, data) {
    return subtle.verify("Ed25519", await subtle.importKey("raw", pub, "Ed25519", false, ["verify"]), sig, data);
  },
};
