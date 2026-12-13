// The slice of WebCrypto that core/ uses, in pure JS, for runtimes without crypto.subtle (Hermes in Expo Go).
// Keys are plain objects that keep their bytes private to this module.
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { gcm } from "@noble/ciphers/aes.js";

const HASHES = { "SHA-1": sha1, "SHA-256": sha256, "SHA-512": sha512 };
const secrets = new WeakMap(); // key object -> raw bytes, so keys stay non-extractable
const name = (alg) => (typeof alg === "string" ? alg : alg.name).toUpperCase();
const hashOf = (h) => {
  const f = HASHES[typeof h === "string" ? h : h?.name];
  if (!f) throw new DOMException("Unsupported hash", "NotSupportedError");
  return f;
};
const bytes = (d) => (d instanceof Uint8Array ? d : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : new Uint8Array(d));
const buf = (u) => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);

function makeKey(raw, algorithm, usages) {
  const key = Object.freeze({ type: "secret", extractable: false, algorithm, usages: [...usages] });
  secrets.set(key, Uint8Array.from(raw));
  return key;
}
function rawOf(key, usage) {
  const raw = secrets.get(key);
  if (!raw || !key.usages.includes(usage)) throw new DOMException("Key cannot be used for " + usage, "InvalidAccessError");
  return raw;
}

// Biometric unlock keeps the password-derived vault key in the keychain behind Face ID / fingerprint, so it needs the
// bytes; nothing else may read them. null when the key didn't come from this module (a native crypto.subtle).
export const rawKeyBytes = (key) => secrets.get(key) ?? null;

export const subtle = {
  async importKey(format, data, alg, _extractable, usages) {
    if (format !== "raw") throw new DOMException("Only raw keys", "NotSupportedError");
    const n = name(alg);
    if (n === "HMAC") return makeKey(bytes(data), { name: n, hash: { name: typeof alg.hash === "string" ? alg.hash : alg.hash.name } }, usages);
    if (n === "PBKDF2") return makeKey(bytes(data), { name: n }, usages);
    if (n === "AES-GCM") {
      const raw = bytes(data);
      if (![16, 24, 32].includes(raw.length)) throw new DOMException("Bad AES key length", "DataError");
      return makeKey(raw, { name: n, length: raw.length * 8 }, usages);
    }
    throw new DOMException("Unsupported algorithm " + n, "NotSupportedError");
  },
  async sign(alg, key, data) {
    if (name(alg) !== "HMAC") throw new DOMException("Only HMAC", "NotSupportedError");
    return buf(hmac(hashOf(key.algorithm.hash), rawOf(key, "sign"), bytes(data)));
  },
  async deriveKey(alg, baseKey, derived, _extractable, usages) {
    if (name(alg) !== "PBKDF2" || name(derived) !== "AES-GCM") throw new DOMException("Only PBKDF2 -> AES-GCM", "NotSupportedError");
    const len = (derived.length || 256) / 8;
    const out = await pbkdf2Async(hashOf(alg.hash), rawOf(baseKey, "deriveKey"), bytes(alg.salt), { c: alg.iterations, dkLen: len, asyncTick: 20 });
    return makeKey(out, { name: "AES-GCM", length: len * 8 }, usages);
  },
  async encrypt(alg, key, data) {
    const aad = alg.additionalData ? bytes(alg.additionalData) : undefined;
    return buf(gcm(rawOf(key, "encrypt"), bytes(alg.iv), aad).encrypt(bytes(data)));
  },
  async decrypt(alg, key, data) {
    const aad = alg.additionalData ? bytes(alg.additionalData) : undefined;
    try {
      return buf(gcm(rawOf(key, "decrypt"), bytes(alg.iv), aad).decrypt(bytes(data)));
    } catch (e) {
      if (e instanceof DOMException) throw e;
      throw new DOMException("The operation failed for an operation-specific reason", "OperationError");
    }
  },
};
