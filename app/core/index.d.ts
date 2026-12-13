// Type declarations for the framework-free vault2fa core (the implementation is plain ES modules).

export type ErrorCode =
  | "INVALID_SECRET" | "UNSUPPORTED_ALGORITHM" | "INVALID_DIGITS" | "INVALID_PERIOD" | "MISSING_LABEL"
  | "NOT_OTPAUTH" | "ONLY_TOTP" | "PASSWORD_TOO_SHORT" | "BAD_KDF" | "DECRYPT_FAILED" | "SYNC_CONFLICT"
  | "JOIN_CANCELLED" | "INVALID_PAIRING_CODE" | "HTTP_ERROR";

/** English fallback message for every error code. */
export const MESSAGES: Record<ErrorCode, string>;

/** Every error thrown by the core carries a stable `code`, so each UI can translate it. */
export class OtpError extends Error {
  constructor(code: ErrorCode, detail?: string);
  name: "OtpError";
  code: ErrorCode;
}

// ---------- OTP ----------
export type Algorithm = "SHA1" | "SHA256" | "SHA512";

export interface Token {
  issuer: string;
  account: string;
  /** Base32, upper-case, no spaces or padding. */
  secret: string;
  algorithm: Algorithm;
  digits: 6 | 7 | 8;
  /** Seconds, 5–300. */
  period: number;
}

export interface OtpOptions {
  algorithm?: Algorithm;
  digits?: number;
  period?: number;
}

export function base32Decode(input: string): Uint8Array;
export function hotp(key: Uint8Array, counter: number | bigint, opts?: Omit<OtpOptions, "period">): Promise<string>;
export function totp(key: Uint8Array, opts?: OtpOptions, nowMs?: number): Promise<string>;
/** Seconds until the current code rolls over. */
export function remaining(period?: number, nowMs?: number): number;
export function parseOtpauth(uri: string): Token;
export function validateToken(t: Partial<Token> & Pick<Token, "secret">): Token;

// ---------- Quick codes ----------
export const MAX_LINES: 500;

export type QuickEntry =
  | { line: string; label: string; token: Token; error?: undefined }
  | { line: string; label: ""; token?: undefined; error: OtpError | Error };

export type QuickResult =
  | (Extract<QuickEntry, { token: Token }> & { code: string; remaining: number })
  | Extract<QuickEntry, { error: OtpError | Error }>;

/** Parse pasted text: `SECRET`, `label|SECRET`, `a|b|…|SECRET` or `otpauth://totp/…`, one per line (max 500). */
export function parseLines(text: string): QuickEntry[];
export function quickCodes(entries: QuickEntry[], nowMs?: number): Promise<QuickResult[]>;
/** One `<original line>|<code>` per valid line. */
export function formatResults(results: QuickResult[]): string;

// ---------- Vault ----------
export const KDF_ITERATIONS: number;

export interface Kdf {
  alg: "PBKDF2-SHA256";
  iterations: number;
  /** Base64. */
  salt: string;
}

/** Keep in memory only. `key` is a non-extractable AES-GCM CryptoKey. */
export interface Session {
  key: CryptoKey;
  kdf: Kdf;
}

export type StoredToken = Token & { id: string; updatedAt: number; deleted?: false };
export interface Tombstone { id: string; updatedAt: number; deleted: true }

export interface Vault {
  tokens: Record<string, StoredToken | Tombstone>;
}

/** Throws `PASSWORD_TOO_SHORT` under 10 characters. */
export function createVault(password: string, iterations?: number): Promise<Session>;
/** Throws `BAD_KDF` or `DECRYPT_FAILED`. */
export function unlockFile(file: string, password: string): Promise<{ session: Session; data: Vault }>;
/** Encrypts `obj` into a self-describing vault file (JSON string). */
export function seal(session: Session, obj: Vault): Promise<string>;
export function open(session: Session, file: string): Promise<Vault>;
/** Last-writer-wins per token id; deletions are tombstones. */
export function merge(a?: Vault, b?: Vault): Vault;
export function emptyVault(): Vault;

// ---------- Sync ----------
/** A sync target only moves the opaque encrypted file. Throw `Conflict` from `push` when `rev` is stale. */
export interface SyncProvider {
  pull(): Promise<{ file: string | null; rev: unknown }>;
  push(file: string, rev: unknown): Promise<unknown>;
}

export class Conflict extends Error {}

/** Pull → merge → push, retrying on `Conflict`. Throws `SYNC_CONFLICT` after 3 attempts, `DECRYPT_FAILED` if the target holds another vault. */
export function syncVault(provider: SyncProvider, session: Session, vault: Vault): Promise<Vault>;
/** Password change: merge the target's file (old or new password) and replace it with one sealed by `newSession`. */
export function rekeyVault(provider: SyncProvider, oldSession: Session, newSession: Session, vault: Vault): Promise<Vault>;
/** If the target holds a different vault, ask for its password and merge this device's tokens into it. */
export function joinRemote(
  provider: SyncProvider,
  session: Session,
  vault: Vault,
  askPassword: () => string | null | undefined | Promise<string | null | undefined>,
): Promise<{ session: Session; vault: Vault }>;

export interface CloudflareConfig {
  type: "cloudflare";
  url: string;
  id: string;
  token: string;
}

export function createCloudflareVault(url: string): Promise<CloudflareConfig>;
export function cloudflareProvider(cfg: Pick<CloudflareConfig, "url" | "id" | "token">): SyncProvider;
export function pairingCode(cfg: Pick<CloudflareConfig, "url" | "id" | "token">): string;
export function parsePairingCode(code: string): CloudflareConfig;

/** Google Drive `appDataFolder` (scope `drive.appdata`). `getToken(true)` must return a fresh OAuth access token. */
export function driveProvider(getToken: (force?: boolean) => string | Promise<string>, fetchFn?: typeof fetch): SyncProvider;
