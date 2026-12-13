// Backup: Google Drive only (the app's appdata folder), the same file format as the old web app.
import { driveProvider } from "../../web/core/index.js";
import { googleToken } from "./google";

export const SYNC_KEY = "vault2fa:sync"; // { type: "drive" }; same key as the old web app

// interactive = started by a tap, so a Google sign-in popup is allowed
export function providerFor(cfg, interactive = false) {
  if (cfg?.type === "drive") return driveProvider((force) => googleToken(force, interactive));
  return null; // anything else (an old own-server setting) is ignored
}
