// Backup targets, the same as the old web app: Google Drive (web) or your own sync server.
import { cloudflareProvider, driveProvider, parsePairingCode, OtpError } from "../../web/core/index.js";
import { googleToken } from "./google";
import config from "./config";

export const SYNC_KEY = "vault2fa:sync"; // { type: "drive" } | { type: "cloudflare", url, id, token }; same key as the old web app

// interactive = started by a tap, so a Google sign-in popup is allowed
export function providerFor(cfg, interactive = false) {
  if (cfg?.type === "cloudflare") return cloudflareProvider(cfg);
  if (cfg?.type === "drive") return driveProvider((force) => googleToken(force, interactive));
  return null;
}

// A pairing code can point anywhere, and joining uploads this device's codes there: only accept our own sync server.
export function trustedPairing(code) {
  const cfg = parsePairingCode(code);
  if (!config.syncUrl || cfg.url !== new URL(config.syncUrl).origin) throw new OtpError("INVALID_PAIRING_CODE");
  return cfg;
}
