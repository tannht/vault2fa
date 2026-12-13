// The phone's backup-session store, with the keychain faked by a Map (expo modules don't load under bun).
import { expect, mock, test } from "bun:test";
import { subtle as js } from "./subtle.js";

const keychain = new Map();
mock.module("expo-secure-store", () => ({
  WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1,
  getItemAsync: async (k) => keychain.get(k) ?? null,
  setItemAsync: async (k, v) => void keychain.set(k, v),
  deleteItemAsync: async (k) => void keychain.delete(k),
}));
mock.module("expo-sharing", () => ({}));
mock.module("expo-document-picker", () => ({}));
mock.module("expo-file-system", () => ({ File: class {}, Paths: {} }));
mock.module("expo", () => ({ isRunningInExpoGo: () => false }));
mock.module("react-native", () => ({ Platform: { OS: "ios" } }));

test("the backup session survives a restart on phones, and is gone once deleted", async () => {
  const real = globalThis.crypto;
  const fake = { subtle: js, getRandomValues: (a) => real.getRandomValues(a), randomUUID: () => real.randomUUID() };
  Object.defineProperty(globalThis, "crypto", { value: fake, configurable: true, writable: true });
  try {
    const { createVault, seal, open } = await import("../core/index.js");
    const { saveBackup, loadBackup } = await import("./storage.js");
    const s = await createVault("correct horse battery", 100000);
    const file = await seal(s, { tokens: {} });
    await saveBackup(s);
    expect(keychain.get("vault2fa.backup")).not.toContain("correct horse"); // the derived key, never the password
    const back = await loadBackup();
    expect(back.kdf).toEqual(s.kdf);
    expect(await open(back, file)).toEqual({ tokens: {} });
    await saveBackup(null);
    expect(await loadBackup()).toBe(null);
    keychain.set("vault2fa.backup", "not json");
    expect(await loadBackup()).toBe(null);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: real, configurable: true, writable: true });
  }
});
