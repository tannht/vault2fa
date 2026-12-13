// Native storage: the device key in the OS keychain/keystore, the encrypted vault file in the app's documents.
import * as SecureStore from "expo-secure-store";
import * as Sharing from "expo-sharing";
import * as DocumentPicker from "expo-document-picker";
import { File, Paths } from "expo-file-system";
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
export const bioAvailable = () => {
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

// shortcut: the backup-password session isn't kept on phones (asked again after a restart); keep it in the keychain if that gets annoying.
export const loadBackup = async () => null;
export const saveBackup = async () => {};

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
