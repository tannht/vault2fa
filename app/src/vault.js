// The app's data layer, same model as the web app: accounts sealed with a random device key,
// backups (files) sealed with a password. All crypto comes from web/core.
import { emptyVault, seal, open, merge, createVault, unlockFile, parseOtpauth, validateToken } from "../../web/core/index.js";
import * as store from "./storage";

const DEVICE_KDF = { alg: "DEVICE" };

const kdfOf = (file) => {
  try {
    return JSON.parse(file).kdf;
  } catch {
    return null;
  }
};

// Returns one of:
//  { locked: true }                     – the accounts are sealed with the backup password ("Require password"): ask for it
//  { session, vault, reset, unsaved }   – reset: a vault existed but this device's key can't open it (kept aside, never overwritten)
//                                         unsaved: the device key couldn't be stored (private browsing)
export async function loadVault() {
  const file = await store.readVault();
  const kdf = file && kdfOf(file);
  if (kdf && kdf.alg !== "DEVICE") return { locked: true };
  const key = await store.loadDeviceKey();
  if (file && key) {
    const session = { key, kdf: DEVICE_KDF };
    try {
      return { session, vault: await open(session, file), reset: false, backup: await store.loadBackup() };
    } catch {}
  }
  if (file) await store.keepUnreadable(file);
  const made = await store.createDeviceKey();
  const session = { key: made.key, kdf: DEVICE_KDF };
  const vault = emptyVault();
  await store.writeVault(await seal(session, vault));
  return { session, vault, reset: !!file, unsaved: !made.saved, backup: null };
}

// "Require password": the accounts on this device are sealed with the backup password
export async function unlockVault(password) {
  const { session, data } = await unlockFile(await store.readVault(), password);
  return { session, vault: data, backup: session };
}

// Forgotten password: nobody can recover it (end-to-end encryption), so the only way forward is to start over on this
// device. The locked copy is kept aside (never overwritten) in case the password comes back; the Drive backup is left as is.
export async function eraseVault() {
  const file = await store.readVault();
  if (file) await store.keepUnreadable(file);
  await store.writeVault("");
  await store.saveBackup(null);
  await store.setItem("vault2fa:sync", null);
  await store.deleteDeviceKey().catch(() => {});
  return loadVault();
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

// a backup file sealed with the backup password (the same format the web app and sync use)
export async function exportBackup(backup, vault) {
  await store.shareFile(`vault2fa-backup-${new Date().toISOString().slice(0, 10)}.json`, await seal(backup, vault));
}
export const readBackup = () => store.pickFile();

// "Require password" on: the copy on this device is sealed with the backup password and the device key is forgotten.
export async function requirePassword(backup, vault) {
  await store.writeVault(await seal(backup, vault));
  await store.deleteDeviceKey();
  await store.saveBackup(null);
}
// …and off again: a fresh device key. Returns the new local session.
export async function dropPassword(backup, vault) {
  const { key } = await store.createDeviceKey();
  const session = { key, kdf: DEVICE_KDF };
  await store.writeVault(await seal(session, vault));
  await store.saveBackup(backup);
  return session;
}
export const keepBackupSession = (s) => store.saveBackup(s);
export const readSetting = (k) => store.getItem(k);
export const writeSetting = (k, v) => store.setItem(k, v);
