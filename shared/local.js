// The extension's local record, local2fa_vault2 (design §8.1). Storage is the
// caller's job. A random local key (LK) encrypts the state; the PIN wraps LK.
import { b64, unb64, toUtf8, fromUtf8, fail } from "./bytes.js";
import { seal, open } from "./seal.js";

const ITERATIONS = 600000;
const LK_AAD = "l2fa-lk-v1";
const STATE_AAD = "l2fa-state-v1";

const pinKey = (c, pin, kdf) => c.pbkdf2(toUtf8(pin), unb64(kdf.salt, 16), kdf.iter, 32);

async function wrapLocalKey(c, pin, lk) {
  const kdf = { salt: b64(c.randomBytes(16)), iter: ITERATIONS };
  return { kdf, lk: await seal(c, await pinKey(c, pin, kdf), LK_AAD, unb64(lk, 32)) };
}

const sealState = (c, lk, state) => seal(c, unb64(lk, 32), STATE_AAD, toUtf8(JSON.stringify(state)));

// Returns { record, lk }; lk stays in memory only
export async function createLocal(c, pin, state, encPub) {
  const lk = b64(c.randomBytes(32));
  return { lk, record: { v: 2, ...(await wrapLocalKey(c, pin, lk)), state: await sealState(c, lk, state), encPub } };
}

// Throws "wrong-pin" only when LK does not open; a damaged state throws
// "cannot-decrypt" and must never be treated as an empty vault.
export async function openLocal(c, pin, record) {
  if (record.v !== 2) fail("unsupported-version");
  const key = await pinKey(c, pin, record.kdf);
  const lk = b64(await open(c, key, LK_AAD, record.lk).catch(() => fail("wrong-pin")));
  return { lk, state: JSON.parse(fromUtf8(await open(c, unb64(lk, 32), STATE_AAD, record.state))) };
}

export const updateLocal = async (c, lk, record, state) => ({ ...record, state: await sealState(c, lk, state) });

// Only the wrap changes; the encrypted state is untouched
export const changePin = async (c, lk, record, pin) => ({ ...record, ...(await wrapLocalKey(c, pin, lk)) });
