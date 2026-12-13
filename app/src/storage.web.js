// Web build: the very same storage as the old web app , so people who used vault2fa.io.vn
// keep their accounts when the site switches to this build. Do not rename these keys.
const FILE = "vault2fa:file"; // the encrypted accounts

// IndexedDB keeps CryptoKeys as non-extractable objects: the device key never exists as bytes in JS.
function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("vault2fa", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onerror = () => reject(req.error);
    req.onsuccess = () => {
      const tx = req.result.transaction("keys", mode);
      const r = fn(tx.objectStore("keys"));
      tx.oncomplete = () => (req.result.close(), resolve(r.result));
      tx.onerror = () => reject(tx.error);
    };
  });
}
const keyGet = (k) => idb("readonly", (s) => s.get(k));
const keyPut = (k, v) => idb("readwrite", (s) => s.put(v, k));
const keyDel = (k) => idb("readwrite", (s) => s.delete(k));

export const loadDeviceKey = () => keyGet("device").catch(() => null);
export const deleteDeviceKey = () => keyDel("device");
// Returns { key, saved }. saved=false: private mode or storage blocked; codes work until the tab closes.
export async function createDeviceKey() {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const saved = await keyPut("device", key).then(() => true, () => false);
  return { key, saved };
}

// the backup-password session (a non-extractable key), so backups don't ask for the password on every visit
// shortcut: no biometric unlock on the web (it would need a passkey with the WebAuthn PRF extension).
export const bioAvailable = () => false;
export const bioNeedsBuild = false;
export const saveBioKey = async () => {};
export const loadBioKey = async () => null;
export const deleteBioKey = async () => {};
export const loadBackup = () => keyGet("backup").catch(() => null);
export const saveBackup = (s) => (s ? keyPut("backup", s) : keyDel("backup")).catch(() => {});

export const readVault = async () => localStorage.getItem(FILE);
export const writeVault = async (text) => localStorage.setItem(FILE, text);
export const keepUnreadable = async (text) => localStorage.setItem(FILE + ":unreadable", text);
export const getItem = async (k) => localStorage.getItem(k);
export const setItem = async (k, v) => (v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v));

export async function shareFile(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function pickFile() {
  return new Promise((resolve) => {
    const input = Object.assign(document.createElement("input"), { type: "file", accept: ".json,application/json,text/plain" });
    input.onchange = () => (input.files[0] ? input.files[0].text().then(resolve) : resolve(null));
    input.click();
  });
}
