// QR pairing computation (design §3). E shows the QR, P scans it.
// Timeouts, the three-attempt limit and transport belong to the caller.
import { b64, unb64, toUtf8, fromUtf8, join, equal, fail } from "./bytes.js";
import { seal, open, agree, keyPair } from "./seal.js";

const PREFIX = "local2fa://pair?";

// Message names, bound into every MAC and payload
export const STEP = {
  commit: "commit", // P > E: c
  nonce: "nonce",   // E > P: nE
  reveal: "reveal", // P > E: t.pub, nP
  join: "join",     // joining device: { deviceId, encPub, sigPub, name }
  grant: "grant",   // vault owner: { vaultId, epoch, VK, logHead, rev }
};

export const createNonce = c => b64(c.randomBytes(16));

// r: "have" if the showing device owns the vault, "need" if it wants to join.
// Returns { p, s, r, e }; e.priv stays on the device.
export async function createOffer(c, r) {
  return { p: b64(c.randomBytes(16)), s: b64(c.randomBytes(16)), r, e: await keyPair(c) };
}

export const offerUri = o => `${PREFIX}v=1&p=${o.p}&k=${o.e.pub}&s=${o.s}&r=${o.r}`;

// Returns { p, s, r, ePub }
export function parseOffer(uri) {
  if (typeof uri !== "string" || !uri.startsWith(PREFIX)) fail("not-a-pairing-qr");
  const pairs = uri.slice(PREFIX.length).split("&").map(x => x.split("="));
  const q = new Map(pairs);
  if (q.size !== pairs.length || pairs.some(x => x.length !== 2)) fail("not-a-pairing-qr");
  if (q.get("v") !== "1") fail("unsupported-version");
  const [p, ePub, s, r] = ["p", "k", "s", "r"].map(k => q.get(k));
  unb64(p, 16);
  unb64(ePub, 32);
  unb64(s, 16);
  if (r !== "have" && r !== "need") fail("not-a-pairing-qr");
  return { p, s, r, ePub };
}

// body: string as it is sent
export async function macMessage(c, { p, s }, step, body) {
  return b64(await c.hmac(unb64(s, 16), join(step, unb64(p, 16), body)));
}

export async function checkMessage(c, offer, step, body, mac) {
  if (!equal(unb64(await macMessage(c, offer, step, body)), unb64(mac, 32))) fail("bad-message");
}

export async function commitment(c, tPub, nP) {
  return b64(await c.sha256(join("l2fa-commit-v1", unb64(tPub, 32), unb64(nP, 16))));
}

// E must call this on the reveal before computing the session
export async function checkReveal(c, commit, tPub, nP) {
  if ((await commitment(c, tPub, nP)) !== commit) fail("bad-commitment");
}

// priv: own ephemeral private key (E: e.priv, P: t.priv).
// Returns { ep, pe, code }: key E > P, key P > E, 6-digit code.
export async function deriveSession(c, { p, s, r, ePub, tPub, nE, nP }, priv) {
  const own = b64(await c.x25519Public(unb64(priv, 32)));
  if (own !== ePub && own !== tPub) fail("bad-public-key");
  const ss = await agree(c, priv, own === ePub ? tPub : ePub);
  const T = await c.sha256(join("l2fa-pair-v1", unb64(p, 16), r, unb64(ePub, 32), unb64(tPub, 32), unb64(nE, 16), unb64(nP, 16)));
  const salt = unb64(s, 16);
  const out = (label, length) => c.hkdf(ss, salt, join(label, T), length);
  const sas = await out("sas", 8);
  return {
    ep: b64(await out("E>P", 32)),
    pe: b64(await out("P>E", 32)),
    // 8-byte big-endian number mod 1,000,000
    code: String(sas.reduce((n, x) => (n * 256 + x) % 1000000, 0)).padStart(6, "0"),
  };
}

const payloadAad = (p, step) => join("l2fa-pair-msg-v1", step, unb64(p, 16));

// join/grant payloads; key is session.ep or session.pe by direction
export const sealPayload = (c, key, p, step, value) =>
  seal(c, unb64(key, 32), payloadAad(p, step), toUtf8(JSON.stringify(value)));

export const openPayload = async (c, key, p, step, box) =>
  JSON.parse(fromUtf8(await open(c, unb64(key, 32), payloadAad(p, step), box)));
