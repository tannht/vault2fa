// "Require password" on phones: the vault stays sealed with this phone's keychain key, and the password is only checked
// here, against a salted PBKDF2 hash kept in the keychain too. Unlocking then takes a fraction of a second instead of
// the 600k-round key derivation, which runs in pure JS on phones. The keychain is the security boundary: someone who
// can read it gets the vault key anyway, so this hash only has to stop guessing, which the backoff below slows down.
// Backup files and Drive keep the full-strength password. The web keeps sealing the vault with the password (fast there).
import * as SecureStore from "expo-secure-store";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const supported = true;
const KEY = "vault2fa.applock";
const OPTS = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };
const ROUNDS = 2000;
const FREE_TRIES = 5; // then 1 s, 2 s, 4 s … up to 5 min between tries
const MAX_WAIT = 300_000;

const b64 = (u) => btoa(String.fromCharCode(...u));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hash = (password, salt, c) => pbkdf2Async(sha256, new TextEncoder().encode(password), salt, { c, dkLen: 32 });
const read = async () => JSON.parse((await SecureStore.getItemAsync(KEY, OPTS)) || "null");
const write = (rec) => SecureStore.setItemAsync(KEY, JSON.stringify(rec), OPTS);

export const isOn = async () => !!(await read());
export async function setPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  await write({ salt: b64(salt), c: ROUNDS, hash: b64(await hash(password, salt, ROUNDS)), fails: 0, until: 0 });
}
export const turnOff = () => SecureStore.deleteItemAsync(KEY, OPTS).catch(() => {});

// true when the password matches; throws { code: "TOO_MANY", wait } while a backoff is running
export async function check(password, now = Date.now()) {
  const rec = await read();
  if (!rec) return true;
  if (now < rec.until) throw Object.assign(new Error("too many tries"), { code: "TOO_MANY", wait: Math.ceil((rec.until - now) / 1000) });
  const got = await hash(password, unb64(rec.salt), rec.c);
  const want = unb64(rec.hash);
  let diff = got.length ^ want.length;
  for (let i = 0; i < want.length; i++) diff |= got[i] ^ want[i];
  if (!diff) return await write({ ...rec, fails: 0, until: 0 }), true;
  const fails = rec.fails + 1;
  await write({ ...rec, fails, until: fails > FREE_TRIES ? now + Math.min(MAX_WAIT, 1000 * 2 ** (fails - FREE_TRIES - 1)) : 0 });
  return false;
}
