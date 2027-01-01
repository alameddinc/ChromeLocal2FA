// Service Worker: context menu + QR decode orchestration

// Accounts are encrypted in storage. Service worker can't decrypt (no PIN).
// New accounts go to an encrypted pending queue; popup merges after PIN entry.
const PENDING_KEY = "local2fa_pending";
const PIN_HASH_KEY = "local2fa_pin_hash";

// Create context menu on install — single item, works on images + canvas + SVG
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "save-2fa",
    title: "Save 2FA Code",
    contexts: ["image", "page", "frame", "video"],
  });
});

// Handle context menu click
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "save-2fa") return;

  try {
    // Check if PIN is set up first
    const pinResult = await chrome.storage.local.get(PIN_HASH_KEY);
    if (!pinResult[PIN_HASH_KEY]) {
      sendNotification("Setup Required", "Open Local2FA and set a PIN first");
      return;
    }

    let dataUrl;
    if (info.srcUrl) {
      // Right-clicked on an <img> — use image URL
      dataUrl = await fetchImageAsDataUrl(info.srcUrl, tab);
    } else {
      // Right-clicked on non-image (canvas, SVG, div, etc.) — ask content script
      const result = await chrome.tabs.sendMessage(tab.id, {
        type: "scan-qr-at-click",
      });
      if (!result || !result.success) {
        throw new Error(result?.error || "No QR code found here. Try right-clicking directly on the QR image.");
      }
      dataUrl = result.dataUrl;
    }

    const qrData = await decodeQRViaOffscreen(dataUrl);
    const account = parseOtpauthUri(qrData);
    await saveAccountToStorage(account);

    sendNotification("2FA Code Saved", `${account.issuer}: ${account.label}`);
  } catch (err) {
    console.error("Local2FA error:", err);
    sendNotification("Error", err.message);
  }
});

async function fetchImageAsDataUrl(srcUrl, tab) {
  try {
    const response = await fetch(srcUrl);
    const blob = await response.blob();
    const arrayBuffer = await blob.arrayBuffer();
    const bytes = new Uint8Array(arrayBuffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return `data:${blob.type || "image/png"};base64,${btoa(binary)}`;
  } catch {
    const result = await chrome.tabs.sendMessage(tab.id, {
      type: "extract-image",
      srcUrl,
    });
    if (!result || !result.success) {
      throw new Error(result?.error || "Failed to extract image from page");
    }
    return result.dataUrl;
  }
}

async function decodeQRViaOffscreen(dataUrl) {
  const existingContexts = await chrome.runtime.getContexts({
    contextTypes: ["OFFSCREEN_DOCUMENT"],
  });

  if (existingContexts.length === 0) {
    await chrome.offscreen.createDocument({
      url: "offscreen/offscreen.html",
      reasons: ["DOM_PARSER"],
      justification: "QR code decoding requires canvas and image rendering",
    });
  }

  const response = await chrome.runtime.sendMessage({
    type: "decode-qr",
    dataUrl,
  });

  if (!response || !response.success) {
    throw new Error(response?.error || "QR decode failed");
  }

  return response.data;
}

function parseOtpauthUri(uri) {
  if (!uri.startsWith("otpauth://totp/")) {
    throw new Error("Not a valid TOTP QR code");
  }

  const url = new URL(uri);
  const params = url.searchParams;

  let fullLabel = decodeURIComponent(url.pathname.replace("/totp/", ""));
  fullLabel = fullLabel.replace(/^\//, "");

  let issuer = params.get("issuer") || "";
  let label = fullLabel;

  if (fullLabel.includes(":")) {
    const parts = fullLabel.split(":");
    if (!issuer) issuer = parts[0].trim();
    label = parts.slice(1).join(":").trim();
  }

  const secret = params.get("secret");
  if (!secret) {
    throw new Error("QR code missing secret");
  }

  return {
    issuer,
    label,
    secret,
    algorithm: params.get("algorithm") || "SHA1",
    digits: parseInt(params.get("digits") || "6", 10),
    period: parseInt(params.get("period") || "30", 10),
    createdAt: Date.now(),
  };
}

// ─── Pending queue encryption ────────────────────────
// Uses PIN hash as key material. Not as strong as PIN-derived key
// (attacker with storage access has the hash), but prevents plaintext
// secret exposure and requires knowing the derivation scheme.

async function derivePendingKey(pinHash) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode("local2fa-pending:" + pinHash),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const salt = new TextEncoder().encode("local2fa-pending-salt-v1");
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 1, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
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

// Same name with a different secret is a different account.
// Keep in sync with popup/popup.js.
function isSameAccount(a, b) {
  const norm = (s) => String(s || "").replace(/[\s=]/g, "").toUpperCase();
  return a.issuer === b.issuer && a.label === b.label && norm(a.secret) === norm(b.secret);
}

// One lock for the popup and the service worker, so an account can't be queued
// between the last check and the delete. Not reentrant: never nest calls.
// Keep the name in sync with popup/popup.js.
function withStorageLock(fn) {
  return navigator.locks.request("local2fa-storage", fn);
}

function saveAccountToStorage(account) {
  return withStorageLock(() => queueAccount(account));
}

async function queueAccount(account) {
  const pinResult = await chrome.storage.local.get(PIN_HASH_KEY);
  const pinHash = pinResult[PIN_HASH_KEY];
  if (!pinHash) {
    throw new Error("PIN not set up yet");
  }

  // Decrypt existing pending queue (if any)
  const pendingKey = await derivePendingKey(pinHash);
  let pending = [];

  const existing = await chrome.storage.local.get(PENDING_KEY);
  if (existing[PENDING_KEY]) {
    try {
      const enc = existing[PENDING_KEY];
      const iv = base64ToArray(enc.iv);
      const ciphertext = base64ToArray(enc.ciphertext);
      const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, pendingKey, ciphertext);
      pending = JSON.parse(new TextDecoder().decode(decrypted));
    } catch {
      // Don't treat an unreadable queue as empty: writing would destroy it
      throw new Error("Pending accounts could not be read. Nothing was saved.");
    }
  }

  // Duplicate check
  const exists = pending.some((a) => isSameAccount(a, account));
  if (exists) {
    throw new Error(`Account "${account.issuer}:${account.label}" already in queue`);
  }

  pending.push(account);

  // Re-encrypt and save
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(pending));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, pendingKey, encoded);

  await chrome.storage.local.set({
    [PENDING_KEY]: {
      iv: arrayToBase64(iv),
      ciphertext: arrayToBase64(new Uint8Array(ciphertext)),
    },
  });
}

function sendNotification(title, message) {
  const isError = title === "Error";
  chrome.action.setBadgeText({ text: isError ? "ERR" : "!" });
  chrome.action.setBadgeBackgroundColor({ color: isError ? "#dc2626" : "#7c5cff" });
  setTimeout(() => chrome.action.setBadgeText({ text: "" }), 3000);
  console.log(`Local2FA: ${title} - ${message}`);
}
