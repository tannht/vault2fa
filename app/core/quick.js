// "Quick codes": paste many secrets, get codes instantly. Nothing is stored or sent anywhere.
// Accepted line formats (one per line):  SECRET  |  label|SECRET  |  a|b|...|SECRET (last field)  |  otpauth://totp/...
import { base32Decode, totp, remaining, parseOtpauth } from "./otp.js";

export const MAX_LINES = 500;

export function parseLines(text) {
  return String(text)
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, MAX_LINES)
    .map((line) => {
      try {
        if (/^otpauth:/i.test(line)) {
          const token = parseOtpauth(line);
          return { line, label: [token.issuer, token.account].filter(Boolean).join(": "), token };
        }
        const parts = line.split("|");
        const secret = parts.pop().replace(/[\s=-]/g, "").toUpperCase();
        base32Decode(secret); // throws OtpError INVALID_SECRET
        // label = first field only: bulk lists often look like "email|password|secret" and the password must not become a name
        return { line, label: parts[0]?.trim() || "", token: { issuer: parts[0]?.trim() || "", account: "", secret, algorithm: "SHA1", digits: 6, period: 30 } };
      } catch (error) {
        return { line, label: "", error };
      }
    });
}

export async function quickCodes(entries, nowMs = Date.now()) {
  return Promise.all(
    entries.map(async (e) => (e.error ? e : { ...e, code: await totp(base32Decode(e.token.secret), e.token, nowMs), remaining: remaining(e.token.period, nowMs) })),
  );
}

// 2fa.live-compatible output: "<original line>|<code>"
export const formatResults = (results) => results.filter((r) => r.code).map((r) => `${r.line}|${r.code}`).join("\n");
