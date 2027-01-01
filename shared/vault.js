// Encrypted vault package, vault key wraps and rollback check (design §2, §8.1).
import { b64, unb64, toUtf8, fromUtf8, concat, join, u32, fail } from "./bytes.js";
import { seal, open, sealTo, openFrom } from "./seal.js";
import { checkVault } from "./merge.js";

const BLOCK = 4096;

const id = s => (unb64(s, 16), s);
const count = n => (Number.isSafeInteger(n) && n > 0 ? n : fail("bad-number"));

export const createVaultKey = c => b64(c.randomBytes(32));
export const createVaultId = c => b64(c.randomBytes(16));

// 4-byte length, JSON, zeros up to a multiple of 4 KB
export function pad(data) {
  const out = new Uint8Array(Math.ceil((data.length + 4) / BLOCK) * BLOCK);
  out.set(concat(u32(data.length), data));
  return out;
}

export function unpad(block) {
  if (block.length === 0 || block.length % BLOCK) fail("bad-padding");
  const length = new DataView(block.buffer, block.byteOffset).getUint32(0);
  if (length > block.length - 4 || block.subarray(4 + length).some(x => x)) fail("bad-padding");
  return block.subarray(4, 4 + length);
}

const vaultAad = p => `l2fa-vault-v1|${id(p.vaultId)}|${count(p.epoch)}|${count(p.rev)}`;

// rev is the new revision being written
export async function sealVault(c, vk, { vaultId, epoch, rev }, vault) {
  checkVault(vault);
  const aad = vaultAad({ vaultId, epoch, rev });
  const box = await seal(c, unb64(vk, 32), aad, pad(toUtf8(JSON.stringify(vault))));
  return { v: 1, vaultId, epoch, rev, ...box };
}

export async function openVault(c, vk, pkg) {
  if (pkg.v !== 1) fail("unsupported-version");
  return checkVault(JSON.parse(fromUtf8(unpad(await open(c, unb64(vk, 32), vaultAad(pkg), pkg)))));
}

// Rejects an older package, or different content under the same revision.
// seen: result of the previous call, or null. Store the new result only after
// the package has been opened.
export async function checkFresh(c, seen, pkg) {
  const digest = b64(await c.sha256(join(vaultAad(pkg), unb64(pkg.iv, 12), unb64(pkg.ct))));
  if (seen && (pkg.vaultId !== seen.vaultId || pkg.rev < seen.rev || pkg.epoch < seen.epoch ||
      (pkg.rev === seen.rev && digest !== seen.digest))) fail("stale-vault");
  return { vaultId: pkg.vaultId, epoch: pkg.epoch, rev: pkg.rev, digest };
}

const wrapInfo = (vaultId, epoch, deviceId) =>
  `l2fa-wrap-v1|${id(vaultId)}|${count(epoch)}|${id(deviceId)}`;

// device: { id, encPub }
export const wrapKey = (c, vk, { vaultId, epoch }, device) =>
  sealTo(c, device.encPub, wrapInfo(vaultId, epoch, device.id), unb64(vk, 32));

// device: { id, enc }
export async function unwrapKey(c, wrap, { vaultId, epoch }, device) {
  const vk = b64(await openFrom(c, device.enc, wrapInfo(vaultId, epoch, device.id), wrap));
  unb64(vk, 32);
  return vk;
}

export async function commitKey(c, vk, epoch) {
  return b64(await c.hkdf(unb64(vk, 32), new Uint8Array(0), toUtf8(`l2fa-commit-vk|${count(epoch)}`), 32));
}
