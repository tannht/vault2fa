// The phones' keychain lock, with the keychain faked by a Map.
import { expect, mock, test } from "bun:test";

const keychain = new Map();
mock.module("expo-secure-store", () => ({
  WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1,
  getItemAsync: async (k) => keychain.get(k) ?? null,
  setItemAsync: async (k, v) => void keychain.set(k, v),
  deleteItemAsync: async (k) => void keychain.delete(k),
}));

test("keychain lock: right password, wrong ones, backoff, off", async () => {
  const lock = await import("./applock.js");
  expect(await lock.isOn()).toBe(false);
  expect(await lock.check("anything")).toBe(true); // off: nothing to check

  await lock.setPassword("correct horse battery");
  expect(await lock.isOn()).toBe(true);
  expect(keychain.get("vault2fa.applock")).not.toContain("correct horse");
  let t = performance.now();
  expect(await lock.check("correct horse battery", 1000)).toBe(true);
  expect(performance.now() - t).toBeLessThan(1000); // the point of it (JIT here; still well under a second on Hermes)

  for (let i = 0; i < 5; i++) expect(await lock.check("wrong password", 1000)).toBe(false); // free tries
  expect(await lock.check("wrong password", 1000)).toBe(false); // 6th: starts a 1 s wait
  expect(lock.check("correct horse battery", 1500)).rejects.toMatchObject({ code: "TOO_MANY", wait: 1 });
  expect(await lock.check("wrong password", 2000)).toBe(false); // 7th: 2 s
  expect(lock.check("correct horse battery", 3000)).rejects.toMatchObject({ code: "TOO_MANY" });
  expect(await lock.check("correct horse battery", 4000)).toBe(true); // resets the count
  expect(await lock.check("wrong password", 4000)).toBe(false);
  expect(await lock.check("correct horse battery", 4000)).toBe(true); // no wait after one miss

  await lock.turnOff();
  expect(await lock.isOn()).toBe(false);
});
