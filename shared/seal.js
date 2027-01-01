// Encryption building blocks (design §2.3, §8.1).
import { b64, unb64, toUtf8, join, fail } from "./bytes.js";

// AES-256-GCM with a fresh random IV. key: bytes, aad: string or bytes.
export async function seal(c, key, aad, data) {
  const iv = c.randomBytes(12);
  return { iv: b64(iv), ct: b64(await c.aesSeal(key, iv, asBytes(aad), data)) };
}

export async function open(c, key, aad, box) {
  const iv = unb64(box.iv, 12);
  const ct = unb64(box.ct);
  try {
    return await c.aesOpen(key, iv, asBytes(aad), ct);
  } catch {
    return fail("cannot-decrypt");
  }
}

const asBytes = x => (typeof x === "string" ? toUtf8(x) : x);

// X25519 that refuses an all-zero result on every platform
export async function agree(c, priv, pub) {
  let ss;
  try {
    ss = await c.x25519(unb64(priv, 32), unb64(pub, 32));
  } catch {
    fail("bad-public-key");
  }
  if (ss.every(x => x === 0)) fail("bad-public-key");
  return ss;
}

export async function keyPair(c, seed = c.randomBytes(32)) {
  return { priv: b64(seed), pub: b64(await c.x25519Public(seed)) };
}

export async function signPair(c, seed = c.randomBytes(32)) {
  return { priv: b64(seed), pub: b64(await c.ed25519Public(seed)) };
}

// { id, enc, sig }: what a device (or a recovery code) is made of
export async function createDevice(c) {
  return { id: b64(c.randomBytes(16)), enc: await keyPair(c), sig: await signPair(c) };
}

const boxKey = (c, ss, epk, encPub, info) =>
  c.hkdf(ss, join(unb64(epk, 32), unb64(encPub, 32)), toUtf8(info), 32);

// Encrypt bytes to a device's X25519 key with a single-use key pair.
// The extension's pending queue uses it with info = PENDING_INFO.
export const PENDING_INFO = "l2fa-pending-v1";

export async function sealTo(c, encPub, info, data) {
  const x = await keyPair(c);
  const key = await boxKey(c, await agree(c, x.priv, encPub), x.pub, encPub, info);
  return { epk: x.pub, ...(await seal(c, key, info, data)) };
}

export async function openFrom(c, enc, info, box) {
  const key = await boxKey(c, await agree(c, enc.priv, box.epk), box.epk, enc.pub, info);
  return open(c, key, info, box);
}
