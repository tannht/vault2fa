// Builds dist/ (what the Worker serves): the Expo app's web export plus the static site files in web/
// (privacy/terms pages, icons, manifest, _headers, analytics, service worker) and the deploy settings in .env.
// Run: node --env-file=.env scripts/build.mjs   (npm run deploy does this)
// GOOGLE_CLIENT_SECRET is deliberately never read: a browser app must not ship it.
import { execFileSync } from "node:child_process";
import { cpSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";

const env = process.env;
const settings = { googleClientId: env.GOOGLE_CLIENT_ID || "", gtmId: env.GTM_ID || "" };
if (settings.gtmId && !/^GTM-[A-Z0-9]+$/.test(settings.gtmId)) throw new Error("GTM_ID must look like GTM-XXXXXXX");
if (settings.googleClientId && !/^[\w-]+\.apps\.googleusercontent\.com$/.test(settings.googleClientId)) throw new Error("GOOGLE_CLIENT_ID is not an OAuth client ID");

const dist = resolve("dist");
rmSync(dist, { recursive: true, force: true });
// only the client ID reaches the app build (EXPO_PUBLIC_* values are inlined into the bundle)
execFileSync("npx", ["expo", "export", "-p", "web", "--output-dir", dist], {
  cwd: "app",
  stdio: "inherit",
  env: { ...Object.fromEntries(Object.entries(env).filter(([k]) => !/SECRET|TOKEN|^GOOGLE_|^EXPO_PUBLIC_/.test(k))), NODE_ENV: "production", EXPO_PUBLIC_GOOGLE_CLIENT_ID: settings.googleClientId },
});

// static site files; web/core and web/i18n.js are bundled into the app, head.html and sw.js are templates
const skip = new Set(["core", "i18n.js", "head.html", "sw.js", "index.html", "app.js"]);
for (const f of readdirSync("web")) if (!skip.has(f)) cpSync(join("web", f), join(dist, f), { recursive: true });
writeFileSync(join(dist, "config.js"), `// Generated from .env by scripts/build.mjs (read by analytics.js)\nexport default ${JSON.stringify(settings, null, 2)};\n`);

// the app page: SEO, social cards, icons and manifest from web/head.html; full-bleed viewport for phones
let html = readFileSync(join(dist, "index.html"), "utf8")
  .replace(/<title>.*?<\/title>/, "")
  .replace(/<meta name="viewport"[^>]*>/, '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />')
  .replace("</head>", readFileSync("web/head.html", "utf8") + "</head>");
if (!html.includes("og:image") || /<script>/.test(html)) throw new Error("index.html: head not injected, or an inline script the CSP would block");
writeFileSync(join(dist, "index.html"), html);

// service worker: precache every shipped file under a cache name derived from their contents
const files = [];
const walk = (dir) => readdirSync(dir).forEach((f) => (statSync(join(dir, f)).isDirectory() ? walk(join(dir, f)) : files.push(join(dir, f).slice(dist.length + 1))));
walk(dist);
const shell = ["./", ...files.filter((f) => !/^(_headers|index\.html|metadata\.json|og-image\.png|robots\.txt|sitemap\.xml|privacy\.html|terms\.html)$/.test(f))].sort();
const hash = createHash("sha256");
shell.forEach((f) => f !== "./" && hash.update(f).update(readFileSync(join(dist, f))));
writeFileSync(
  join(dist, "sw.js"),
  readFileSync("web/sw.js", "utf8").replace("__CACHE__", "vault2fa-" + hash.digest("hex").slice(0, 12)).replace("__SHELL__", JSON.stringify(shell)),
);

if (settings.gtmId) {
  // let GTM and Google Analytics load; inline "Custom HTML" tags stay blocked (no 'unsafe-inline')
  const headers = readFileSync(join(dist, "_headers"), "utf8")
    .replace("script-src 'self'", "script-src 'self' https://www.googletagmanager.com https://*.googletagmanager.com")
    .replace("img-src 'self'", "img-src 'self' https://*.google-analytics.com https://*.googletagmanager.com");
  if (!headers.includes("googletagmanager")) throw new Error("could not add GTM to the CSP in _headers");
  writeFileSync(join(dist, "_headers"), headers);
}
if (files.some((f) => readFileSync(join(dist, f)).includes("GOCSPX"))) throw new Error("a Google client secret ended up in dist/");
console.log("dist/ built:", { googleClientId: !!settings.googleClientId, gtmId: settings.gtmId || "(off)", files: shell.length });
