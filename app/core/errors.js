// Every error thrown by the core carries a stable `code`, so each UI can show it in its own language.
export const MESSAGES = {
  INVALID_SECRET: "Secret is not valid base32",
  UNSUPPORTED_ALGORITHM: "Unsupported algorithm (use SHA1, SHA256 or SHA512)",
  INVALID_DIGITS: "Digits must be 6, 7 or 8",
  INVALID_PERIOD: "Period must be 5–300 seconds",
  MISSING_LABEL: "Issuer or account name is required",
  NOT_OTPAUTH: "Not an otpauth:// URI",
  ONLY_TOTP: "Only TOTP is supported",
  PASSWORD_TOO_SHORT: "Password must be at least 10 characters",
  BAD_KDF: "Invalid or unsafe key-derivation parameters",
  DECRYPT_FAILED: "Wrong password, a different vault, or corrupted data",
  SYNC_CONFLICT: "Sync conflict, try again later",
  JOIN_CANCELLED: "Join cancelled",
  INVALID_PAIRING_CODE: "Invalid pairing code",
  HTTP_ERROR: "Sync server error",
};

export class OtpError extends Error {
  constructor(code, detail) {
    super(MESSAGES[code] + (detail ? ` (${detail})` : ""));
    this.name = "OtpError";
    this.code = code;
  }
}
