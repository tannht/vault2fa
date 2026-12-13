import { OtpError } from "./errors.js";
// RFC 4226 (HOTP) / RFC 6238 (TOTP) + otpauth:// URI parsing. Pure WebCrypto, runs in browser and Bun.

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALGOS = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

export function base32Decode(input) {
  const s = input.toUpperCase().replace(/[\s=-]/g, "");
  if (!s || /[^A-Z2-7]/.test(s)) throw new OtpError("INVALID_SECRET");
  let bits = 0, value = 0;
  const out = [];
  for (const c of s) {
    value = (value << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  if (!out.length) throw new OtpError("INVALID_SECRET"); // a single character is no key (HMAC rejects an empty one)
  return new Uint8Array(out);
}

export async function hotp(key, counter, { algorithm = "SHA1", digits = 6 } = {}) {
  const hash = ALGOS[algorithm];
  if (!hash) throw new OtpError("UNSUPPORTED_ALGORITHM", algorithm);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
  const o = mac[mac.length - 1] & 15;
  const bin = ((mac[o] & 127) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

export function totp(key, { algorithm = "SHA1", digits = 6, period = 30 } = {}, nowMs = Date.now()) {
  return hotp(key, Math.floor(nowMs / 1000 / period), { algorithm, digits });
}

export function remaining(period = 30, nowMs = Date.now()) {
  return period - (Math.floor(nowMs / 1000) % period);
}

// otpauth://totp/Issuer:account?secret=...&issuer=...&algorithm=SHA1&digits=6&period=30
export function parseOtpauth(uri) {
  let u, label;
  try {
    u = new URL(String(uri).trim());
    label = decodeURIComponent(u.pathname.replace(/^\/+/, ""));
  } catch {
    throw new OtpError("NOT_OTPAUTH");
  }
  if (u.protocol !== "otpauth:") throw new OtpError("NOT_OTPAUTH");
  if (u.hostname !== "totp") throw new OtpError("ONLY_TOTP");
  const p = u.searchParams;
  const [lIssuer, account] = label.includes(":") ? label.split(/:(.*)/s) : ["", label];
  return validateToken({
    issuer: p.get("issuer") || lIssuer.trim(),
    account: (account || "").trim(),
    secret: p.get("secret") || "",
    algorithm: (p.get("algorithm") || "SHA1").toUpperCase(),
    digits: Number(p.get("digits") || 6),
    period: Number(p.get("period") || 30),
  });
}

export function validateToken(t) {
  const secret = String(t.secret).toUpperCase().replace(/[\s=-]/g, "");
  base32Decode(secret); // throws if invalid
  if (!ALGOS[t.algorithm]) throw new OtpError("UNSUPPORTED_ALGORITHM");
  if (![6, 7, 8].includes(t.digits)) throw new OtpError("INVALID_DIGITS");
  if (!Number.isInteger(t.period) || t.period < 5 || t.period > 300) throw new OtpError("INVALID_PERIOD");
  if (!t.issuer && !t.account) throw new OtpError("MISSING_LABEL");
  return { issuer: String(t.issuer).slice(0, 100), account: String(t.account).slice(0, 200), secret, algorithm: t.algorithm, digits: t.digits, period: t.period };
}
