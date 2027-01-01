// Signed membership log (design §8.1). Entry: { body, sig }; the signature
// covers the exact body bytes, which are never re-serialised.
import { b64, unb64, toUtf8, fromUtf8, join, fail } from "./bytes.js";
import { commitKey } from "./vault.js";

const signed = body => join("l2fa-log-v1", body);

// Verifies entries on top of `state` (null = from the start) and returns the
// new state: { n, head, epoch, vkCommit, devices: [{ id, encPub, sigPub }] }.
// Throws on the first bad entry; the caller then keeps its old state.
export async function verifyLog(c, state, entries) {
  for (const entry of entries) state = await step(c, state, entry);
  return state;
}

async function step(c, state, entry) {
  const raw = unb64(entry.body);
  let b;
  try {
    b = JSON.parse(fromUtf8(raw));
  } catch {
    fail("bad-log");
  }
  const need = ok => ok || fail("bad-log");
  need(b && b.device && Number.isSafeInteger(b.at));
  const { id, encPub, sigPub } = b.device;
  unb64(id, 16);
  unb64(encPub, 32);
  unb64(sigPub, 32);
  unb64(b.vkCommit, 32);
  const device = { id, encPub, sigPub };
  let devices = state ? state.devices : [];
  const known = devices.find(d => d.id === id);

  need(b.n === (state ? state.n + 1 : 1));
  need(b.prev === (state ? state.head : null));
  need(b.type === "remove" ? typeof b.lost === "boolean" : b.lost === undefined);
  if (b.type === "create") {
    need(!state && b.by === id && b.epoch === 1);
    devices = [device];
  } else if (b.type === "add") {
    need(state && !known && b.epoch === state.epoch && b.vkCommit === state.vkCommit);
    devices = [...devices, device];
  } else if (b.type === "remove") {
    need(known && known.encPub === encPub && known.sigPub === sigPub && b.epoch === state.epoch + 1);
    devices = devices.filter(d => d.id !== id);
  } else {
    fail("bad-log");
  }

  // The signer must have been active before this entry
  const signer = state ? state.devices.find(d => d.id === b.by) : device;
  need(signer);
  need(await c.ed25519Verify(unb64(signer.sigPub, 32), unb64(entry.sig, 64), signed(raw)));
  return { n: b.n, head: b64(await c.sha256(raw)), epoch: b.epoch, vkCommit: b.vkCommit, devices };
}

// change: { type, device: { id, encPub, sigPub }, vk, lost?, at }
// vk: current vault key for create/add, the NEW one for remove.
// by: signing device { id, sig }. Returns { entry, state }.
export async function appendLog(c, state, change, by) {
  const { type, device, vk, lost, at } = change;
  const epoch = state ? state.epoch + (type === "remove" ? 1 : 0) : 1;
  const body = toUtf8(JSON.stringify({
    n: state ? state.n + 1 : 1,
    prev: state ? state.head : null,
    type,
    device: { id: device.id, encPub: device.encPub, sigPub: device.sigPub },
    epoch,
    vkCommit: await commitKey(c, vk, epoch),
    lost: type === "remove" ? !!lost : undefined,
    by: by.id,
    at,
  }));
  const entry = { body: b64(body), sig: b64(await c.ed25519Sign(unb64(by.sig.priv, 32), signed(body))) };
  return { entry, state: await verifyLog(c, state, [entry]) };
}

// An unwrapped vault key must be the one the log committed to
export async function checkVaultKey(c, state, vk) {
  if ((await commitKey(c, vk, state.epoch)) !== state.vkCommit) fail("wrong-vault-key");
}
