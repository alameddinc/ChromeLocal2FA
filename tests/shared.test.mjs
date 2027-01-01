// Run: node --test tests/shared.test.mjs
// All keys and accounts below are made up.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { webcrypto as c } from "../shared/webcrypto.js";
import { b64, unb64 } from "../shared/bytes.js";
import { agree, createDevice, sealTo, openFrom, PENDING_INFO } from "../shared/seal.js";
import * as V from "../shared/vault.js";
import * as L from "../shared/log.js";
import * as P from "../shared/pair.js";
import * as M from "../shared/merge.js";
import { createRecoveryCode, openRecoveryCode } from "../shared/recovery.js";
import { createLocal, openLocal, updateLocal, changePin } from "../shared/local.js";

const vec = JSON.parse(fs.readFileSync(new URL("../shared/vectors.json", import.meta.url)));
const hex = s => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = b => Buffer.from(b).toString("hex");
// Same primitives, but "random" values come from the vector
const replay = (...values) => ({ ...c, randomBytes: () => unb64(values.shift()) });
const flip = s => (s[0] === "A" ? "B" : "A") + s.slice(1);
const publicOf = d => ({ id: d.id, encPub: d.enc.pub, sigPub: d.sig.pub });

test("primitives match the RFC vectors", async () => {
  // RFC 7748 section 6.1
  const bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assert.equal(toHex(await c.x25519Public(bob)), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  assert.equal(toHex(await c.x25519(bob, alicePub)), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
  // RFC 5869 A.1
  assert.equal(
    toHex(await c.hkdf(new Uint8Array(22).fill(0x0b), hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"), 42)),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
  // RFC 8032 section 7.1, test 1
  const seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  assert.equal(toHex(await c.ed25519Public(seed)), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
  assert.equal(toHex(await c.ed25519Sign(seed, new Uint8Array(0))),
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
});

test("vectors: pairing", async () => {
  const { offer, uri, t, nE, nP, commit, session, message } = vec.pairing;
  assert.equal(P.offerUri(offer), uri);
  const scanned = P.parseOffer(uri);
  assert.deepEqual(scanned, { p: offer.p, s: offer.s, r: offer.r, ePub: offer.e.pub });
  assert.equal(await P.commitment(c, t.pub, nP), commit);
  const transcript = { ...scanned, tPub: t.pub, nE, nP };
  assert.deepEqual(await P.deriveSession(c, transcript, offer.e.priv), session);
  assert.deepEqual(await P.deriveSession(c, transcript, t.priv), session);
  const box = JSON.parse(message.body);
  assert.equal(await P.macMessage(c, offer, message.step, message.body), message.mac);
  assert.deepEqual(await P.openPayload(c, session.pe, offer.p, message.step, box), message.value);
  assert.deepEqual(await P.sealPayload(replay(box.iv), session.pe, offer.p, message.step, message.value), box);
});

test("vectors: vault package, wrap, log, recovery", async () => {
  const { vk, vault, package: pkg } = vec.vault;
  assert.deepEqual(await V.openVault(c, vk, pkg), vault);
  assert.deepEqual(await V.sealVault(replay(pkg.iv), vk, pkg, vault), pkg);
  const w = vec.wrap;
  assert.equal(await V.unwrapKey(c, w.box, w, vec.device), w.vk);
  assert.deepEqual(await V.wrapKey(replay(w.xPriv, w.box.iv), w.vk, w, publicOf(vec.device)), w.box);
  const state = await L.verifyLog(c, null, vec.log.entries);
  assert.deepEqual(state, vec.log.state);
  await L.checkVaultKey(c, state, vec.log.newVk);
  await assert.rejects(L.checkVaultKey(c, state, vec.log.vk), /wrong-vault-key/);
  assert.deepEqual(await openRecoveryCode(c, vec.recovery.code), vec.recovery.device);
});

for (const { name, a, b, merged } of vec.merge) {
  test(`vectors: merge, ${name}`, () => {
    assert.deepEqual(M.mergeVaults(a, b), merged);
    assert.deepEqual(M.mergeVaults(b, a), merged);
  });
}

test("vault package: tampering, wrong key and rollback are refused", async () => {
  const { vk, package: pkg } = vec.vault;
  for (const bad of [{ rev: 43 }, { epoch: 4 }, { vaultId: flip(pkg.vaultId) }, { ct: flip(pkg.ct) }]) {
    await assert.rejects(V.openVault(c, vk, { ...pkg, ...bad }), /cannot-decrypt/);
  }
  await assert.rejects(V.openVault(c, V.createVaultKey(c), pkg), /cannot-decrypt/);
  const seen = await V.checkFresh(c, null, pkg);
  await V.checkFresh(c, seen, pkg);
  await V.checkFresh(c, seen, { ...pkg, rev: 43 });
  await assert.rejects(V.checkFresh(c, seen, { ...pkg, rev: 41 }), /stale-vault/);
  await assert.rejects(V.checkFresh(c, seen, { ...pkg, ct: flip(pkg.ct) }), /stale-vault/);
});

test("sealed box: pending queue round trip, all-zero shared secret refused", async () => {
  const d = await createDevice(c);
  const box = await sealTo(c, d.enc.pub, PENDING_INFO, Uint8Array.of(1, 2, 3));
  assert.deepEqual([...await openFrom(c, d.enc, PENDING_INFO, box)], [1, 2, 3]);
  await assert.rejects(openFrom(c, d.enc, "other", box), /cannot-decrypt/);
  const zero = b64(new Uint8Array(32));
  await assert.rejects(agree(c, d.enc.priv, zero), /bad-public-key/);
  // A platform that returns zeros instead of throwing
  await assert.rejects(agree({ ...c, x25519: async () => new Uint8Array(32) }, d.enc.priv, zero), /bad-public-key/);
});

test("pairing: changed reveal, MAC or QR is refused", async () => {
  const { offer, uri, t, nP, commit, message } = vec.pairing;
  await P.checkReveal(c, commit, t.pub, nP);
  await assert.rejects(P.checkReveal(c, commit, t.pub, flip(nP)), /bad-commitment/);
  await P.checkMessage(c, offer, message.step, message.body, message.mac);
  await assert.rejects(P.checkMessage(c, offer, P.STEP.grant, message.body, message.mac), /bad-message/);
  for (const bad of ["https://example.com", uri.replace("v=1", "v=2"), uri + "&r=need", uri.replace("r=have", "r=x")]) {
    assert.throws(() => P.parseOffer(bad));
  }
});

test("log: forged, reordered and unauthorised entries are refused", async () => {
  const [a, b, x] = await Promise.all([1, 2, 3].map(() => createDevice(c)));
  const vk = V.createVaultKey(c);
  const first = await L.appendLog(c, null, { type: "create", device: publicOf(a), vk, at: 1 }, a);
  const second = await L.appendLog(c, first.state, { type: "add", device: publicOf(b), vk, at: 2 }, a);
  const third = await L.appendLog(c, second.state, { type: "remove", device: publicOf(a), vk: V.createVaultKey(c), lost: true, at: 3 }, b);
  assert.deepEqual(third.state.devices.map(d => d.id), [b.id]);
  assert.equal(third.state.epoch, 2);

  const bad = /bad-log/;
  const add = { type: "add", device: publicOf(x), vk, at: 4 };
  await assert.rejects(L.appendLog(c, first.state, add, x), bad); // never a member
  await assert.rejects(L.appendLog(c, third.state, add, b), bad); // old vault key
  await assert.rejects(L.appendLog(c, first.state, add, { ...x, id: a.id }), bad); // wrong signature
  await assert.rejects(L.verifyLog(c, null, [first.entry, third.entry]), bad);
  await assert.rejects(L.verifyLog(c, third.state, [second.entry]), bad);
});

test("recovery code: typing differences pass, a wrong character does not", async () => {
  const code = await createRecoveryCode(c);
  assert.match(code, /^([A-Z2-7]{4}-){8}[A-Z2-7]{2}$/);
  const device = await openRecoveryCode(c, code);
  assert.deepEqual(await openRecoveryCode(c, code.toLowerCase().replaceAll("-", " ")), device);
  const typed = vec.recovery.code;
  await assert.rejects(openRecoveryCode(c, flip(typed)), /bad-recovery-code/);
});

test("local record: PIN change keeps the state, damage is not an empty vault", async () => {
  const { record, lk } = await createLocal(c, "1234", { rev: 1 }, vec.device.enc.pub);
  const changed = await changePin(c, lk, await updateLocal(c, lk, record, { rev: 2 }), "5678");
  assert.deepEqual(await openLocal(c, "5678", changed), { lk, state: { rev: 2 } });
  await assert.rejects(openLocal(c, "1234", changed), /wrong-pin/);
  const damaged = { ...changed, state: { ...changed.state, ct: flip(changed.state.ct) } };
  await assert.rejects(openLocal(c, "5678", damaged), /cannot-decrypt/);
});

// --- Merge rules ---

const ID = n => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const DAY = 86400000;
const sample = { issuer: "Example", label: "user", secret: "aaaa aaaa", createdAt: 1 };
const one = M.addAccount(M.emptyVault(), ID(1), sample, M.makeStamp(1000, 0, "a"));

test("stamps grow even when the clock is behind or the counter is full", () => {
  assert.equal(M.nextStamp(one, "b", 5), M.makeStamp(1000, 1, "b"));
  const full = M.renameAccount(one, ID(1), "label", "x", M.makeStamp(1000, 0xffff, "a"));
  assert.equal(M.nextStamp(full, "b", 5), M.makeStamp(1001, 0, "b"));
});

test("trash: 30 days, restore, then permanent delete", () => {
  const gone = M.deleteAccount(one, ID(1), M.makeStamp(2000, 0, "a"));
  assert.equal(M.accountRows(gone).length, 0);
  assert.ok(M.purgeExpired(gone, 2000 + 30 * DAY - 1).accounts[ID(1)].otp);
  const back = M.restoreAccount(gone, ID(1), M.makeStamp(3000, 0, "a"));
  assert.equal(M.accountRows(back).length, 1);
  assert.ok(M.purgeExpired(back, 90 * DAY).accounts[ID(1)].otp);
  const purged = M.purgeExpired(gone, 2000 + 30 * DAY);
  assert.equal(purged.accounts[ID(1)].otp, null);
  assert.throws(() => M.restoreAccount(purged, ID(1), M.makeStamp(4000, 0, "a")), /not-allowed/);
  assert.throws(() => M.purgeAccount(one, ID(1)), /not-allowed/);
});

test("rows: exact duplicates share a row, a different key or name does not", () => {
  const add = (v, n, change) => M.addAccount(v, ID(n), { ...sample, ...change }, M.makeStamp(1000 + n, 0, "a"));
  const v = add(add(add(one, 2, { secret: "AAAAAAAA" }), 3, { secret: "BBBBBBBB" }), 4, { label: "other" });
  assert.deepEqual(M.accountRows(v), [[ID(1), ID(2)], [ID(3)], [ID(4)]]);
});

test("unknown vault version and a living account without a key are refused", () => {
  assert.throws(() => M.mergeVaults(one, { ...one, v: 2 }), /unsupported-version/);
  const account = one.accounts[ID(1)];
  const purge = account.restored;
  const del = { ts: M.makeStamp(2000, 0, "a"), seen: M.makeStamp(999, 0, "a") }; // has not seen the last change
  for (const bad of [{ otp: null }, { otp: null, purge }, { otp: null, purge, del }, { purge }]) {
    const broken = { ...one, accounts: { [ID(1)]: { ...account, ...bad } } };
    assert.throws(() => M.mergeVaults(broken, broken), /bad-vault/);
    assert.throws(() => M.mergeVaults(one, broken), /bad-vault/);
  }
});

test("a key that is empty once normalized is refused when added and when merged", () => {
  const account = one.accounts[ID(1)];
  for (const secret of ["", " \t\n", "= ="]) {
    assert.throws(() => M.addAccount(M.emptyVault(), ID(1), { ...sample, secret }, account.restored), /bad-vault/);
    const broken = { ...one, accounts: { [ID(1)]: { ...account, otp: { ...account.otp, secret } } } };
    assert.throws(() => M.mergeVaults(broken, M.emptyVault()), /bad-vault/);
    assert.throws(() => M.mergeVaults(M.emptyVault(), broken), /bad-vault/);
  }
});

test("random three-device histories: merge order never matters and no key is lost", () => {
  let seed = 28;
  const rnd = n => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0, (seed >>> 8) % n);
  let purges = 0;
  let survived = 0;
  for (let run = 0; run < 5000; run++) {
    const devices = [one, one, one];
    for (let i = 0; i < 12; i++) {
      const d = rnd(3);
      const v = devices[d];
      const stamp = M.nextStamp(v, "abc"[d], 1000 + rnd(50)); // skewed clocks
      const account = v.accounts[ID(1)];
      const action = rnd(6);
      if (action === 0) devices[d] = M.mergeVaults(v, devices[rnd(3)]);
      else if (action === 1) devices[d] = M.addAccount(v, ID(100 * run + i + 2), sample, stamp);
      else if (M.isAlive(account)) {
        devices[d] = action === 2 ? M.deleteAccount(v, ID(1), stamp)
          : M.renameAccount(v, ID(1), action === 3 ? "issuer" : "label", `n${i}`, stamp);
      } else if (account.otp) {
        devices[d] = action < 4 ? M.restoreAccount(v, ID(1), stamp) : M.purgeAccount(v, ID(1));
      }
    }
    const [a, b, x] = devices;
    const merged = M.mergeVaults(M.mergeVaults(a, b), x); // checkVault: living accounts have keys
    assert.deepEqual(M.mergeVaults(a, M.mergeVaults(b, x)), merged);
    assert.deepEqual(M.mergeVaults(M.mergeVaults(x, b), a), merged);
    assert.deepEqual(M.mergeVaults(merged, a), merged);
    const ids = new Set(devices.flatMap(v => Object.keys(v.accounts)));
    assert.equal(Object.keys(merged.accounts).length, ids.size);
    if (devices.some(v => !v.accounts[ID(1)].otp)) {
      const last = merged.accounts[ID(1)];
      if (last.otp) survived++;
      else purges++;
      assert.equal(!!last.otp, [last.issuer[1], last.label[1], last.restored].some(s => s > last.purge));
    }
  }
  assert.ok(purges > 50 && survived > 50, `too few permanent deletes: ${purges}/${survived}`);
});
