<p align="center"><img src="https://raw.githubusercontent.com/tannht/vault2fa/main/app/public/logo.svg" alt="Vault2FA" width="360"></p>

# Vault2FA

Open-source 2FA (TOTP) authenticator. **Codes are computed in your browser**. Nothing is sent to a server just to
get a code. Optionally keep an **end-to-end encrypted vault** synced through Google Drive or Cloudflare.

[![npm](https://img.shields.io/npm/v/vault2fa)](https://www.npmjs.com/package/vault2fa) [![CI](https://github.com/tannht/vault2fa/actions/workflows/ci.yml/badge.svg)](https://github.com/tannht/vault2fa/actions/workflows/ci.yml)

[Live demo](https://vault2fa.io.vn) · [Tiếng Việt](https://github.com/tannht/vault2fa/blob/main/README.vi.md) · [Integrate into your site](https://github.com/tannht/vault2fa/blob/main/docs/integration.md) · [Security](https://github.com/tannht/vault2fa/blob/main/SECURITY.md) · [Changelog](https://github.com/tannht/vault2fa/blob/main/CHANGELOG.md)

- **Simple start**: open the app and scan a QR code. No account, no password until you turn on backup.
- **Saved accounts**: encrypted on the device (AES-256-GCM, random non-extractable device key; optional "Require password to open"), offline-first PWA.
- **Code without saving**: paste `SECRET`, `name|SECRET` or `otpauth://…` lines and get live codes. Nothing is stored or sent.
- **Sync**: Google Drive (`appDataFolder`, no server needed) or a Cloudflare Worker + D1 (free tier, one command).
  Sync targets only ever store the encrypted file.
- **Library**: framework-free ES modules (`vault2fa`). Works in browsers, Node ≥ 20, Bun, Deno and Workers. Errors carry stable codes for your own i18n.

## Repository layout
```
app/core/     the library (the only part published to npm, as "vault2fa"): otp, quick, vault, sync, errors + index.d.ts
app/public/   the website's static files (privacy/terms pages, icons, manifest, CSP headers, analytics)
app/site/     the website's SEO head and service worker templates (filled in by scripts/build.mjs)
worker/       sync API: Cloudflare Worker + D1 (also runs under Bun via server.js); not in the npm package
app/          the app (Expo / React Native) for iPhone, Android and the website: accounts, QR scan, code without saving, Drive backup, password lock
test/         bun test: RFC 6238 vectors, crypto, merge, sync, Drive (fake API), server
```

## Use the library
```bash
npm i vault2fa
```
```js
import { parseLines, quickCodes, formatResults, OtpError } from "vault2fa";

const results = await quickCodes(parseLines("GitHub|JBSWY3DPEHPK3PXP"));
// [{ line, label: "GitHub", token: {...}, code: "123456", remaining: 17 }]
results.filter((r) => r.error).forEach((r) => console.log(r.error.code)); // e.g. "INVALID_SECRET"
```
TypeScript types are included. See [docs/integration.md](https://github.com/tannht/vault2fa/blob/main/docs/integration.md) for a Next.js tool page, the vault API and sync.

## Run the website
The website is the app's web build (`app/`, react-native-web). `npm run deploy` builds it into `dist/` and deploys it on a
Cloudflare Worker; any static host serving `dist/` with the headers in `app/public/_headers` works too. Backup and sync
go through Google Drive (set `GOOGLE_CLIENT_ID` in `app/.env`, [setup](#google-drive-setup)); without it, people back up
with encrypted files.

HTTPS is required outside `localhost`, because WebCrypto, service workers and the camera need a secure context.

### Google Drive setup
1. Google Cloud Console → enable the **Google Drive API**.
2. OAuth consent screen: add the scope `https://www.googleapis.com/auth/drive.appdata`. The app can only see its own hidden folder.
3. Credentials → OAuth client ID → **Web application** → *Authorized JavaScript origins* = your site's origin.
4. Put the client ID in `app/.env` as `GOOGLE_CLIENT_ID` (the build passes it to the app), then `npm run deploy`.
5. Phones: create an OAuth client of type **iOS** (bundle ID `vn.io.vault2fa`) and one of type **Android** (package `vn.io.vault2fa` + the signing key's SHA-1), set `EXPO_PUBLIC_GOOGLE_IOS_CLIENT_ID` and `EXPO_PUBLIC_GOOGLE_CLIENT_ID` in `app/.env` (see `app/.env.example`), then build the app (`npx expo run:ios` / `run:android`, or EAS). Expo Go can't sign in to Google.
6. For `npx expo start --web` on your machine, put `EXPO_PUBLIC_GOOGLE_CLIENT_ID=<client id>` in `app/.env` (git-ignored) and add `http://localhost:8081` (or the port you use) to the authorized origins.

## Phone app (preview)
`app/` is an Expo app that uses the library in `app/core` and the translations in `app/src/strings.js`. It runs in **Expo Go**, so nothing has to be built:
```bash
cd app && npm install
npx expo start          # scan the QR code with Expo Go (Android) or the Camera app (iOS)
npx expo start --web    # or try it in a browser
bun test src/           # the pure-JS WebCrypto it uses on Hermes is checked against the real one
```
Accounts are sealed with a random key kept in the iOS Keychain / Android Keystore (expo-secure-store). Backup files use the same format as the web app, so a file exported from one opens in the other.
Not yet: Google Drive / server sync and "Require password to open". Expo Go has no native crypto, so creating or opening a backup file can take tens of seconds on a phone.

## Security model (short)
- Backups (Google Drive, sync server, backup files) are `{ v:2, kdf:{PBKDF2-SHA256, 600000, random salt}, iv, ct }`, encrypted with the backup password. The header is authenticated as AES-GCM AAD, and KDF settings below 100k are refused.
- On the device, the same format with `kdf:{alg:"DEVICE"}` is sealed with a random non-extractable AES key kept in IndexedDB, like Google Authenticator: anyone holding the unlocked device can see the codes. "Require password to open" seals it with the backup password instead, keeps no key at rest, and locks after 5 minutes in the background.
- The sync server stores a random vault id, a hash of a random 256-bit token, and ciphertext. A leaked pairing code exposes only ciphertext.
- **There is no password recovery.**

Details, threat model and how to report a vulnerability: [SECURITY.md](SECURITY.md).

## Known limitations
- Google Drive has no compare-and-swap, so two devices writing within the same instant can overwrite each other. The next sync merges again.
- The Google access token is kept in memory (about 1 hour). Renewing it needs a tap.
- QR scanning uses `BarcodeDetector` (Chromium/Android). On Safari and Firefox, paste the link or type the secret instead.
- TOTP only (no HOTP or Steam). Changing the vault password is not implemented yet.

## Development
```bash
bun test          # unit + integration tests
bun start         # http://localhost:8787 (serves dist/: build it first with node scripts/build.mjs)
npx wrangler dev  # same app on the Workers runtime
```
To add a language, copy the `en` block in `app/src/strings.js`. A test checks that every language has every key and the same {placeholders}; add RTL languages to `RTL`.
`npm run deploy` builds `dist/` (the app's web export, `app/public/`, and the head and service worker in `app/site/`) with the settings in `app/.env` (copy `app/.env.example`: Google client ID, optional
Google Tag Manager ID), then deploys with the git-ignored `wrangler.deploy.toml`. The Google client secret is
never needed or shipped.
To add a sync target, implement `{ pull() → {file, rev}, push(file, rev) }` and throw `Conflict` when `rev` is stale.

## Releasing (maintainers)
Only `app/core` is published. Add the changes under a new heading in `CHANGELOG.md`, then:
```bash
npm version patch   # or minor / major: bumps package.json and creates the vX.Y.Z tag
git push --follow-tags
```
The `Release` workflow runs the tests, checks that the tag matches `package.json`, publishes to npm with provenance
(secret `NPM_TOKEN`) and creates a GitHub Release whose notes are that version's CHANGELOG section.

## License
MIT
