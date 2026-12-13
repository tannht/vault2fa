// Native storage: the device key in the OS keychain/keystore, the encrypted vault file in the app's documents.
import * as SecureStore from "expo-secure-store";
import * as Sharing from "expo-sharing";
import * as DocumentPicker from "expo-document-picker";
import { File, Paths } from "expo-file-system";
import { Platform } from "react-native";
import { isRunningInExpoGo } from "expo";
import { rawKeyBytes } from "./subtle";

const KEY = "vault2fa.device";
const KEY_OPTS = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };
const vaultFile = () => new File(Paths.document, "vault2fa.json");

const b64 = (u) => btoa(String.fromCharCode(...u));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const importKey = (raw) => crypto.subtle.importKey("raw", unb64(raw), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);

// a keychain read error propagates: never replace a key we merely failed to read
export async function loadDeviceKey() {
  const raw = await SecureStore.getItemAsync(KEY, KEY_OPTS);
  return raw ? importKey(raw) : null;
}
export const deleteDeviceKey = () => SecureStore.deleteItemAsync(KEY, KEY_OPTS);
export async function createDeviceKey() {
  const raw = b64(crypto.getRandomValues(new Uint8Array(32)));
  await SecureStore.setItemAsync(KEY, raw, KEY_OPTS);
  return { key: await importKey(raw), saved: true };
}

// Biometric unlock: the password-derived key, readable only after Face ID / fingerprint. The OS deletes access to it
// when the enrolled faces or fingerprints change; the password then opens the app again.
const BIO = "vault2fa.bio";
const BIO_OPTS = (prompt) => ({ ...KEY_OPTS, requireAuthentication: true, authenticationPrompt: prompt });
// Expo Go on iPhone has no Face ID permission (NSFaceIDUsageDescription), so iOS refuses biometric keychain items there:
// it takes a build of this app (app.json declares the permission).
export const bioNeedsBuild = Platform.OS === "ios" && isRunningInExpoGo();
export const bioAvailable = () => {
  if (bioNeedsBuild) return false;
  try {
    return SecureStore.canUseBiometricAuthentication();
  } catch {
    return false;
  }
};
export async function saveBioKey(key, prompt) {
  const raw = rawKeyBytes(key);
  if (!raw) throw new Error("biometric unlock is not available here");
  await SecureStore.setItemAsync(BIO, b64(raw), BIO_OPTS(prompt));
}
export async function loadBioKey(prompt) {
  const raw = await SecureStore.getItemAsync(BIO, BIO_OPTS(prompt));
  return raw ? importKey(raw) : null;
}
export const deleteBioKey = () => SecureStore.deleteItemAsync(BIO, KEY_OPTS).catch(() => {});

// The backup-password session ({ key, kdf }), kept like the web app keeps it in IndexedDB, so turning on the lock,
// exporting or syncing doesn't ask for the password (and redo the slow key derivation) after every restart.
// Only while the app opens without a password: "Require password" deletes it (see requirePassword in vault.js).
const BACKUP = "vault2fa.backup";
export async function loadBackup() {
  try {
    const saved = JSON.parse((await SecureStore.getItemAsync(BACKUP, KEY_OPTS)) || "null");
    return saved ? { key: await importKey(saved.key), kdf: saved.kdf } : null;
  } catch {
    return null; // unreadable: the password is simply asked again
  }
}
export async function saveBackup(session) {
  const raw = session && rawKeyBytes(session.key);
  if (raw) await SecureStore.setItemAsync(BACKUP, JSON.stringify({ key: b64(raw), kdf: session.kdf }), KEY_OPTS).catch(() => {});
  else await SecureStore.deleteItemAsync(BACKUP, KEY_OPTS).catch(() => {});
}

// small settings (sync target); the keychain, because a sync target holds an access token
const itemKey = (k) => k.replace(/[^\w.-]/g, "_");
export const getItem = (k) => SecureStore.getItemAsync(itemKey(k), KEY_OPTS);
export const setItem = (k, v) => (v == null ? SecureStore.deleteItemAsync(itemKey(k), KEY_OPTS) : SecureStore.setItemAsync(itemKey(k), v, KEY_OPTS));

export async function readVault() {
  const f = vaultFile();
  return f.exists ? f.text() : null;
}

// write a temp file, then move it over the old one, so a crash never leaves half a vault
export async function writeVault(text) {
  const tmp = new File(Paths.document, "vault2fa.json.tmp");
  if (tmp.exists) tmp.delete();
  tmp.create();
  await tmp.write(text);
  await tmp.move(vaultFile(), { overwrite: true });
}

export async function keepUnreadable(text) {
  const f = new File(Paths.document, `vault2fa.unreadable-${Date.now()}.json`);
  f.create();
  await f.write(text);
}

export async function shareFile(name, text) {
  const f = new File(Paths.cache, name);
  if (f.exists) f.delete();
  f.create();
  await f.write(text);
  await Sharing.shareAsync(f.uri, { mimeType: "application/json", UTI: "public.json" });
}

export async function pickFile() {
  const r = await DocumentPicker.getDocumentAsync({ type: ["application/json", "text/*", "*/*"], copyToCacheDirectory: true });
  if (r.canceled) return null;
  return new File(r.assets[0].uri).text();
}
