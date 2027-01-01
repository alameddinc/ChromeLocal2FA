# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Local2FA, please report it responsibly:

1. **Do NOT open a public issue**
2. Email: [create a GitHub Security Advisory](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability) on this repository
3. Include steps to reproduce and potential impact

We will acknowledge receipt within 48 hours and provide a fix timeline.

## Security Architecture

### Encryption

| Layer | Algorithm | Iterations | Purpose |
|---|---|---|---|
| PIN verification | PBKDF2-SHA256 | 600,000 | Verify PIN without storing it |
| Data encryption | AES-256-GCM | - | Encrypt/decrypt account secrets |
| Key derivation | PBKDF2-SHA256 | 300,000 | Derive AES key from PIN |

### Design Principles

- **Zero plaintext storage**: All TOTP secrets are encrypted at rest with AES-256-GCM
- **No session persistence**: PIN is required on every popup open (not cached in `chrome.storage.session`)
- **Separate salts**: PIN hash and encryption key use independent random salts
- **Brute-force resistance**: PBKDF2 with high iteration counts makes PIN guessing impractical
- **Lockout mechanism**: 5 failed PIN attempts trigger a 30-second lockout
- **No network dependency**: All crypto operations use the Web Crypto API locally

### Threat Model

| Threat | Mitigation |
|---|---|
| Storage dump (attacker reads chrome.storage) | AES-256-GCM encryption; secrets unreadable without PIN |
| PIN brute-force | PBKDF2 600K iterations (~0.5s per attempt); 4-digit PIN = ~83 minutes, 6-digit = ~139 hours |
| Clipboard snooping | Codes auto-clear from UI; clipboard write is user-initiated |
| Extension compromise | Open-source code, no external dependencies loaded at runtime |
| Stolen backup file | Export JSON is not encrypted. The Forgot PIN backup is protected only by the 4-6 digit PIN, and accounts still in its pending queue are readable without it. Keep both private |
| Service worker access | Pending accounts encrypted; service worker cannot decrypt without PIN |

## Supported Versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Dependencies

All third-party libraries are vendored (no npm install, no CDN):

- jsQR v1.4.0 - MIT License
- otpauth v9.3.6 - MIT License
- qrcode-generator v1.4.4 - MIT License
