# Local2FA

<p align="center">
  <img src="icons/icon-128.png" alt="Local2FA" width="96" height="96">
</p>

<p align="center">
  <strong>Browser-native 2FA authenticator. Right-click any QR code to save it.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/manifest-v3-green.svg" alt="Manifest V3">
  <img src="https://img.shields.io/badge/zero-data%20collection-brightgreen.svg" alt="Zero Data Collection">
</p>

---

A Chrome extension that saves 2FA QR codes directly from web pages and generates TOTP codes locally. No accounts, no cloud, no tracking.

## Features

- **Right-click to save** - Right-click any 2FA QR code image and select "Save 2FA Code"
- **PIN protected** - 4-6 digit PIN required on every open, with lockout after failed attempts
- **AES-256-GCM encryption** - All secrets encrypted at rest using a key derived from your PIN
- **PBKDF2 key derivation** - 600K iterations for PIN hash, 300K for encryption key
- **Live TOTP codes** - Real-time countdown with visual progress ring
- **Copy on click** - Click any code to copy it to clipboard
- **Search** - Filter accounts by issuer or label
- **Edit accounts** - Right-click to edit issuer, label, or delete
- **QR code export** - View QR code in edit modal to transfer to phone
- **JSON export/import** - Backup and restore your accounts
- **Favicon support** - Automatic issuer icons for 50+ services
- **Fully offline** - No network requests except image fetch and favicons
- **Open source** - Audit the code yourself

## Installation

### From source (Developer mode)

1. Clone this repository:
   ```bash
   git clone https://github.com/AlameddinCelik/local2fa.git
   ```

2. Open Chrome and go to `chrome://extensions`

3. Enable **Developer mode** (top right)

4. Click **Load unpacked** and select the `local2fa` folder

5. The Local2FA icon appears in your toolbar

## Usage

### Save a 2FA code

1. Go to any website that shows a 2FA QR code
2. **Right-click** the QR code image
3. Select **"Save 2FA Code"** from the context menu
4. Open the Local2FA popup to see your code

### View codes

1. Click the Local2FA icon in your toolbar
2. Enter your PIN
3. Your TOTP codes are displayed with live countdown

### Export / Import

1. Open Local2FA popup → Settings (gear icon)
2. **Export JSON** downloads all accounts (decrypted)
3. **Import JSON** restores from a backup file (merge or replace)

**Replace all** and **Forgot PIN** delete accounts, so both stay locked until you save a backup and select the saved file to check it. The Forgot PIN backup is encrypted: restore it with **Import JSON** and your old PIN.

## Security

| Layer | Detail |
|---|---|
| Storage encryption | AES-256-GCM via Web Crypto API |
| PIN hash | PBKDF2-SHA256, 600,000 iterations, random salt |
| Key derivation | PBKDF2-SHA256, 300,000 iterations, separate salt |
| PIN entry | Required on every popup open |
| Lockout | 5 failed attempts = 30 second lockout |
| Pending queue | Encrypted in service worker (no plaintext secrets) |

See [SECURITY.md](SECURITY.md) for full threat model and architecture details.

## Privacy

**Local2FA collects zero data.** No analytics, no telemetry, no server. Everything stays on your device.

See [PRIVACY.md](PRIVACY.md) for the full privacy policy.

## Project Structure

```
local2fa/
├── manifest.json           # Chrome MV3 manifest
├── service-worker.js       # Context menu, QR decode orchestration
├── content-script.js       # Fallback image extraction for blob: URIs
├── popup/
│   ├── popup.html          # Extension popup UI
│   ├── popup.css           # Dark theme styles
│   └── popup.js            # PIN, TOTP display, encryption, export/import
├── offscreen/
│   ├── offscreen.html      # Offscreen document for QR decoding
│   └── offscreen.js        # Canvas + jsQR decode logic
├── lib/
│   ├── jsqr.js             # QR code decoder (vendored, MIT)
│   ├── otpauth.js          # TOTP generation (vendored, MIT)
│   └── qrcode-generator.js # QR code SVG rendering (vendored, MIT)
├── utils/
│   ├── crypto.js           # Crypto reference (PBKDF2, AES-GCM)
│   ├── storage.js          # Storage helpers
│   └── totp.js             # TOTP wrapper
└── icons/
    ├── icon-16.png
    ├── icon-48.png
    └── icon-128.png
```

## Permissions

| Permission | Reason |
|---|---|
| `contextMenus` | Right-click "Save 2FA Code" menu item |
| `storage` | Store encrypted accounts in `chrome.storage.local` |
| `offscreen` | QR decoding needs canvas (unavailable in service workers) |
| `activeTab` | Access current tab to fetch QR code images |
| `clipboardWrite` | Copy TOTP codes on click |
| `<all_urls>` | Fetch QR images and favicons from any website |

## Tech Stack

- **Chrome Extension Manifest V3**
- **Web Crypto API** (AES-GCM, PBKDF2)
- **Vanilla JS** - No framework, no build step
- **jsQR** - QR code decoding
- **otpauth** - TOTP generation (RFC 6238)
- **qrcode-generator** - QR code SVG rendering

## Contributing

1. Fork this repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -m 'feat: add my feature'`)
4. Push to the branch (`git push origin feature/my-feature`)
5. Open a Pull Request

Run the tests with `node --test tests/data-loss.test.js` (no dependencies).

Please follow [conventional commits](https://www.conventionalcommits.org/) for commit messages.

## License

[MIT](LICENSE) - Alameddin Celik
