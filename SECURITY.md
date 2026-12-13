# Security

## Reporting a vulnerability
Please **do not open a public issue**. Use GitHub's *Report a vulnerability* (private security advisory) on this
repository. We aim to acknowledge within 3 days and to ship a fix or mitigation within 30 days for confirmed issues.

## What Vault2FA protects
| Asset | Protection |
|---|---|
| 2FA secrets in *Code without saving* | Computed in the browser with WebCrypto; never stored or sent. The textarea is cleared after 5 minutes in the background. |
| Accounts on the device | AES-256-GCM. By default the key is a random, non-extractable AES key that the browser keeps in IndexedDB (like Google Authenticator: whoever holds the unlocked device sees the codes). With *Require password to open*, the key is PBKDF2-SHA256 of the backup password (600 000 iterations, random 16-byte salt), nothing is kept at rest, and the app locks after 5 minutes in the background. |
| Vault file integrity | The KDF header is authenticated (AAD). Files asking for < 100 000 or > 10 000 000 iterations are refused. |
| Backups: Google Drive, sync server, backup files | Always encrypted with the backup password (PBKDF2-SHA256, 600 000 iterations). On a device without *Require password*, the derived non-extractable key is kept in IndexedDB so background sync works. Targets hold only the encrypted file. The server stores `sha256(token)` for a random 256-bit bearer token per vault. |
| Pairing code | Grants read/write access to the **ciphertext** only. The backup password is still required. |

## Out of scope / known limits
- A compromised device or browser (malware, malicious extensions) can read secrets while the app is open, and, without *Require password to open*, from the device storage.
- Weak backup passwords can be brute-forced offline by anyone who obtains the encrypted file. Use a long passphrase.
- No password recovery and no password change yet.
- Google Drive has no atomic compare-and-swap. Simultaneous writes from two devices can lose the later write until the next sync.
- Anyone hosting the PWA can change its code. Self-host, or pin a reviewed version, if that matters to you.
