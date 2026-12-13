# Changelog

All notable changes to the `vault2fa` npm package (`app/core`) are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).
The release workflow copies a version's section into its GitHub Release.

## [Unreleased]

### Added
- `rekeyVault(provider, oldSession, newSession, vault)`: change the password of a synced vault. The target's file is
  merged (old or new password) and replaced by one sealed with the new session.

## [1.0.0] - 2026-12-06

First public release.

### Added
- TOTP (RFC 6238) and HOTP (RFC 4226) on WebCrypto: SHA1, SHA256 and SHA512, 6 to 8 digits, period 5 to 300 s.
- `otpauth://totp/…` parsing and token validation.
- Quick codes: `parseLines`, `quickCodes` and `formatResults` for `SECRET`, `label|SECRET` and `otpauth://` lines (up to 500).
- Encrypted vault: PBKDF2-SHA256 (600k iterations) and AES-256-GCM, with the KDF header bound as AAD. Files that try to
  downgrade or overload the KDF are refused.
- Last-writer-wins `merge` with tombstones.
- Sync: `syncVault` (pull, merge, push, retry on `Conflict`) and `joinRemote`, with Google Drive (`appDataFolder`)
  and Cloudflare Worker providers. Pairing codes for the Cloudflare provider.
- `OtpError` with stable `code` values and English `MESSAGES`, for your own i18n.
- TypeScript declarations (`index.d.ts`).

### Security
- Malformed vault files, otpauth URIs and pairing codes fail with an `OtpError` code instead of a raw
  `SyntaxError` or `TypeError`.
- `open()` drops entries that `merge` cannot order, and `__proto__` keys.
- Pairing-code URLs are reduced to their origin.

[1.0.0]: https://github.com/tannht/vault2fa/releases/tag/v1.0.0
