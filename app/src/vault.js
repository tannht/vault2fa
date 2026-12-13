// The app's data layer, same model as the web app: accounts sealed with a random device key,
// backups (files) sealed with a password. All crypto comes from web/core.
import { emptyVault, seal, open, merge, createVault, unlockFile, parseOtpauth, validateToken } from "../../web/core/index.js";
import * as store from "./storage";

const DEVICE_KDF = { alg: "DEVICE" };
const b64 = (u) => btoa(String.fromCharCode(...u));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// Returns { session, vault, reset }. reset = a vault existed but this device's key can't open it (it is kept aside).
export async function loadVault() {
  let raw = await store.getDeviceKey(); // a keychain error propagates: never replace a key we merely failed to read
  if (!raw) {
    raw = b64(crypto.getRandomValues(new Uint8Array(32)));
    await store.setDeviceKey(raw);
  }
  const key = await crypto.subtle.importKey("raw", unb64(raw), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const session = { key, kdf: DEVICE_KDF };
  const file = await store.readVault();
  if (!file) return { session, vault: emptyVault(), reset: false };
  try {
    return { session, vault: await open(session, file), reset: false };
  } catch {
    await store.keepUnreadable(file);
    return { session, vault: emptyVault(), reset: true };
  }
}

export const saveVault = async (session, vault) => store.writeVault(await seal(session, vault));

export function usable(x) {
  try {
    return !x.deleted && !!validateToken(x);
  } catch {
    return false;
  }
}
export const accounts = (vault) =>
  Object.values(vault.tokens)
    .filter(usable)
    .sort((a, b) => (a.issuer || a.account).localeCompare(b.issuer || b.account));

// Adds tokens whose secret isn't saved yet. Returns [nextVault, addedCount].
export function withTokens(vault, tokens) {
  const have = new Set(accounts(vault).map((x) => x.secret));
  const next = { ...vault.tokens };
  let n = 0;
  for (const tk of tokens) {
    if (have.has(tk.secret)) continue;
    have.add(tk.secret);
    const id = crypto.randomUUID();
    next[id] = { ...tk, id, updatedAt: Date.now() };
    n++;
  }
  return [{ ...vault, tokens: next }, n];
}
export const withoutToken = (vault, id) => ({ ...vault, tokens: { ...vault.tokens, [id]: { id, updatedAt: Date.now(), deleted: true } } });

// A setup key or an otpauth:// link, plus an optional name.
export function parseInput(key, name) {
  const k = key.trim(), n = name.trim();
  if (/^otpauth:/i.test(k)) {
    const tk = parseOtpauth(k);
    return n ? { ...tk, issuer: n } : tk;
  }
  return validateToken({ secret: k, issuer: n, account: "", algorithm: "SHA1", digits: 6, period: 30 });
}

export async function exportBackup(vault, password) {
  const session = await createVault(password); // slow on purpose (PBKDF2 600k)
  await store.shareFile(`vault2fa-backup-${new Date().toISOString().slice(0, 10)}.json`, await seal(session, vault));
}
export async function readBackup() {
  return store.pickFile();
}
export async function importBackup(vault, text, password) {
  const { data } = await unlockFile(text, password);
  return merge(vault, data);
}
