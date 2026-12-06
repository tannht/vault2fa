import { OtpError } from "./errors.js";
// Self-describing encrypted vault file. Any storage (localStorage, Google Drive, Cloudflare, a USB stick) only sees this:
//   { v: 2, kdf: { alg: "PBKDF2-SHA256", iterations, salt }, iv, ct }
// key = PBKDF2-SHA256(password, random salt) -> AES-256-GCM; the kdf header is bound to the ciphertext as AAD.

export const KDF_ITERATIONS = 600_000;
const MIN_ITERATIONS = 100_000; // refuse files that try to downgrade the KDF
const MAX_ITERATIONS = 10_000_000; // and files that would hang the device

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); // spread of a big array overflows the stack
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function deriveKey(password, kdf) {
  if (kdf?.alg !== "PBKDF2-SHA256" || !(kdf.iterations >= MIN_ITERATIONS && kdf.iterations <= MAX_ITERATIONS)) throw new OtpError("BAD_KDF");
  let salt;
  try {
    salt = unb64(kdf.salt);
  } catch {
    throw new OtpError("BAD_KDF");
  }
  const pw = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: kdf.iterations }, pw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// session = { key (non-extractable CryptoKey), kdf } — lives in memory only
export async function createVault(password, iterations = KDF_ITERATIONS) {
  if (String(password).length < 10) throw new OtpError("PASSWORD_TOO_SHORT");
  const kdf = { alg: "PBKDF2-SHA256", iterations, salt: b64(crypto.getRandomValues(new Uint8Array(16))) };
  return { key: await deriveKey(password, kdf), kdf };
}

// malformed input becomes DECRYPT_FAILED instead of a raw SyntaxError
function parseFile(file) {
  try {
    const f = JSON.parse(file);
    if (f && typeof f.iv === "string" && typeof f.ct === "string") return f;
  } catch {}
  throw new OtpError("DECRYPT_FAILED");
}

// keep only entries merge() can order, and never a key that could touch Object.prototype
function clean(data) {
  const tokens = {};
  for (const [id, t] of Object.entries(data?.tokens || {})) {
    if (id !== "__proto__" && t && typeof t === "object" && Number.isFinite(t.updatedAt)) tokens[id] = t;
  }
  return { ...data, tokens };
}

export async function unlockFile(file, password) {
  const { kdf } = parseFile(file);
  const session = { key: await deriveKey(password, kdf), kdf };
  return { session, data: await open(session, file) };
}

export async function seal(session, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // fresh nonce every write
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(JSON.stringify(session.kdf)) }, session.key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 2, kdf: session.kdf, iv: b64(iv), ct: b64(ct) });
}

export async function open(session, file) {
  const { kdf, iv, ct } = parseFile(file);
  let data;
  try {
    data = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: enc.encode(JSON.stringify(kdf)) }, session.key, unb64(ct))));
  } catch {
    throw new OtpError("DECRYPT_FAILED");
  }
  return clean(data);
}

// Vault = { tokens: { [id]: { id, updatedAt, deleted?, ...token } } }. Last-writer-wins per token; deletions are tombstones.
export function merge(a = { tokens: {} }, b = { tokens: {} }) {
  const tokens = { ...a.tokens };
  for (const [id, t] of Object.entries(b.tokens || {})) {
    if (!tokens[id] || t.updatedAt > tokens[id].updatedAt) tokens[id] = t;
  }
  return { tokens };
}

export const emptyVault = () => ({ tokens: {} });
