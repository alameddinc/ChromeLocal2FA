# Privacy Policy

**Last updated:** May 2025

## Overview

Local2FA is a browser extension that generates TOTP (Time-based One-Time Password) codes entirely on your device. Your privacy is our top priority.

## Data Collection

**Local2FA collects absolutely no data.** Specifically:

- No analytics or telemetry
- No tracking pixels or cookies
- No network requests to our servers (we have none)
- No usage statistics
- No crash reports sent externally
- No personal information collected

## Data Storage

All data is stored **locally on your device** using Chrome's built-in `chrome.storage.local` API:

- **2FA secrets**: Encrypted with AES-256-GCM using a key derived from your PIN via PBKDF2 (300,000 iterations)
- **PIN verification hash**: Stored as a PBKDF2-derived hash (600,000 iterations) with a random salt. Your actual PIN is never stored.
- **No cloud sync**: Data never leaves your device unless you explicitly use the Export feature

## Network Access

The extension requests `<all_urls>` host permission solely to:

1. **Fetch QR code images** from web pages when you right-click and select "Save 2FA Code"
2. **Load favicon images** from Google's favicon service (`https://www.google.com/s2/favicons`) to display issuer icons

No other network requests are made. The extension has no backend server.

## Encryption

- **Algorithm**: AES-256-GCM (Web Crypto API)
- **Key derivation**: PBKDF2 with SHA-256
- **PIN hash**: 600,000 iterations with random 16-byte salt
- **Encryption key**: 300,000 iterations with separate random salt
- **All secrets are encrypted at rest** - raw TOTP secrets are never stored in plaintext

## Permissions Explained

| Permission | Why |
|---|---|
| `contextMenus` | Right-click menu to save QR codes |
| `storage` | Store encrypted accounts locally |
| `offscreen` | Decode QR codes using canvas (service workers have no DOM) |
| `activeTab` | Access the current tab to extract QR code images |
| `clipboardWrite` | Copy TOTP codes to clipboard on click |
| `<all_urls>` | Fetch QR code images and favicons from any site |

## Third-Party Libraries

All libraries are vendored (bundled) locally. No external CDN requests:

- **jsQR** - QR code decoding (MIT License)
- **otpauth** - TOTP generation (MIT License)
- **qrcode-generator** - QR code rendering (MIT License)

## Your Rights

- **Export**: You can export all your accounts as a JSON file at any time
- **Delete**: Uninstalling the extension removes all stored data
- **Inspect**: The extension is open-source; you can audit the code yourself

## Changes

If this privacy policy changes, the update will be reflected in this file with an updated date.

## Contact

For privacy concerns, please open an issue on our [GitHub repository](https://github.com/AlameddinCeworkit/local2fa).
