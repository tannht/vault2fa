// Web build (for testing in a browser): localStorage stands in for the keychain and the documents folder.
// shortcut: the device key sits next to the vault in localStorage; the real web app (web/) uses a non-extractable IndexedDB key.
const KEY = "vault2fa-app:device";
const FILE = "vault2fa-app:file";

export const getDeviceKey = async () => localStorage.getItem(KEY);
export const setDeviceKey = async (b64) => localStorage.setItem(KEY, b64);
export const readVault = async () => localStorage.getItem(FILE);
export const writeVault = async (text) => localStorage.setItem(FILE, text);
export const keepUnreadable = async (text) => localStorage.setItem(`${FILE}:unreadable-${Date.now()}`, text);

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
