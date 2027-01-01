// Recovery code (design §4.2): 160 random bits as 32 Base32 characters plus
// 2 check characters, in groups of four.
import { b64, toUtf8, join, fail } from "./bytes.js";
import { keyPair, signPair } from "./seal.js";

const ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(bytes) {
  const bits = Array.from(bytes, x => x.toString(2).padStart(8, "0")).join("");
  return bits.match(/.{5}/g).map(x => ABC[parseInt(x, 2)]).join("");
}

function unbase32(str) {
  const bits = Array.from(str, x => ABC.indexOf(x).toString(2).padStart(5, "0")).join("");
  return Uint8Array.from(bits.match(/.{8}/g), x => parseInt(x, 2));
}

// First 10 bits of SHA-256("l2fa-recovery-check-v1" ‖ secret)
const check = async (c, secret) =>
  base32((await c.sha256(join("l2fa-recovery-check-v1", secret))).subarray(0, 5)).slice(0, 2);

export async function createRecoveryCode(c) {
  const secret = c.randomBytes(20);
  return (base32(secret) + (await check(c, secret))).match(/.{1,4}/g).join("-");
}

// Same shape as createDevice: the recovery entry is an ordinary log device and
// its id is also the lookup id. Spaces, dashes and letter case are ignored.
export async function openRecoveryCode(c, text) {
  const code = String(text).replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z2-7]{34}$/.test(code)) fail("bad-recovery-code");
  const secret = unbase32(code.slice(0, 32));
  if ((await check(c, secret)) !== code.slice(32)) fail("bad-recovery-code");
  const out = (name, length) => c.hkdf(secret, new Uint8Array(0), toUtf8(`l2fa-recovery-${name}-v1`), length);
  return {
    id: b64(await out("id", 16)),
    enc: await keyPair(c, await out("enc", 32)),
    sig: await signPair(c, await out("sig", 32)),
  };
}
