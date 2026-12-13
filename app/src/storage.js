// Native storage: the device key in the OS keychain/keystore, the encrypted vault file in the app's documents.
import * as SecureStore from "expo-secure-store";
import * as Sharing from "expo-sharing";
import * as DocumentPicker from "expo-document-picker";
import { File, Paths } from "expo-file-system";

const KEY = "vault2fa.device";
const KEY_OPTS = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };
const vaultFile = () => new File(Paths.document, "vault2fa.json");

export const getDeviceKey = () => SecureStore.getItemAsync(KEY, KEY_OPTS);
export const setDeviceKey = (b64) => SecureStore.setItemAsync(KEY, b64, KEY_OPTS);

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
