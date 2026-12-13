// Builds dist/ (what the Worker serves) from web/ plus the deploy settings in .env.
// Run: node --env-file=.env scripts/build.mjs   (npm run deploy does this)
// GOOGLE_CLIENT_SECRET is deliberately never read: a browser app must not ship it.
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";

const env = process.env;
const settings = {
  googleClientId: env.GOOGLE_CLIENT_ID || "",
  syncUrl: env.SYNC_URL || "",
  gtmId: env.GTM_ID || "",
};
if (settings.gtmId && !/^GTM-[A-Z0-9]+$/.test(settings.gtmId)) throw new Error("GTM_ID must look like GTM-XXXXXXX");
if (settings.googleClientId && !/^[\w-]+\.apps\.googleusercontent\.com$/.test(settings.googleClientId)) throw new Error("GOOGLE_CLIENT_ID is not an OAuth client ID");
if (settings.syncUrl && !/^https:\/\//.test(settings.syncUrl)) throw new Error("SYNC_URL must start with https://");

rmSync("dist", { recursive: true, force: true });
cpSync("web", "dist", { recursive: true });
writeFileSync("dist/config.js", `// Generated from .env by scripts/build.mjs\nexport default ${JSON.stringify(settings, null, 2)};\n`);

if (settings.gtmId) {
  // let GTM and Google Analytics load; inline "Custom HTML" tags stay blocked (no 'unsafe-inline')
  const headers = readFileSync("dist/_headers", "utf8")
    .replace("script-src 'self'", "script-src 'self' https://www.googletagmanager.com https://*.googletagmanager.com")
    .replace("img-src 'self'", "img-src 'self' https://*.google-analytics.com https://*.googletagmanager.com");
  if (!headers.includes("googletagmanager")) throw new Error("could not add GTM to the CSP in _headers");
  writeFileSync("dist/_headers", headers);
}
console.log("dist/ built:", { googleClientId: !!settings.googleClientId, syncUrl: settings.syncUrl || "(off)", gtmId: settings.gtmId || "(off)" });
