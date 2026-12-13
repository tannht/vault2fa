# Integrating Vault2FA into your site

The core in `app/core/` (npm: `vault2fa`) has no dependencies and no UI. Your site keeps its own layout, design system
and i18n, and calls these functions. The example below is a Next.js App Router tool page at `/tools/2fa`.

## 1. Quick codes (stateless, recommended first)

```tsx
// app/[locale]/tools/2fa/QuickCodes.tsx
"use client";
import { useEffect, useState } from "react";
import { parseLines, quickCodes, formatResults } from "vault2fa";
import { useTranslations } from "next-intl"; // or your i18n library

export default function QuickCodes() {
  const t = useTranslations("twofa");
  const [text, setText] = useState("");
  const [results, setResults] = useState<any[]>([]);

  useEffect(() => {
    const entries = parseLines(text);
    let alive = true;
    const run = async () => {
      const r = await quickCodes(entries);
      if (alive) setResults(r);
    };
    run();
    const id = setInterval(run, 1000); // codes roll over every period
    return () => { alive = false; clearInterval(id); };
  }, [text]);

  return (
    <>
      <textarea value={text} onChange={(e) => setText(e.target.value)}
        spellCheck={false} autoComplete="off" autoCapitalize="off" /* keep secrets out of cloud spellcheckers */ />
      <ul>
        {results.map((r, i) => (
          <li key={i}>
            {r.error ? <span>{t(`err.${r.error.code}`)}</span>
                     : <button onClick={() => navigator.clipboard.writeText(r.code)}>{r.label} {r.code} ({r.remaining}s)</button>}
          </li>
        ))}
      </ul>
      <button onClick={() => navigator.clipboard.writeText(formatResults(results))}>{t("copyAll")}</button>
    </>
  );
}
```

- **Line formats:** `SECRET`, `label|SECRET`, `a|b|…|SECRET` (the last field is the secret, the first field becomes the label), or `otpauth://totp/…`. At most 500 lines (`MAX_LINES`).
- **Errors:** every error is an `OtpError` with a stable `code` (`INVALID_SECRET`, `ONLY_TOTP`, …). English fallbacks are in `MESSAGES`, and translations (zh, es, hi, ar, fr, bn, pt, ru, id, vi) are in `app/src/strings.js` under `err.*`.
- **Copy-all output:** `formatResults()` produces one `<original line>|<code>` per line, the same format 2fa.live users expect.

## 2. Page hygiene for a secrets tool (important)

People paste real 2FA secrets into this page. A secret is effectively a login factor.

- **No secrets in network calls.** The core never sends them, so don't add an "API" that does.
- **No session-replay or input-capturing analytics on this route** (Hotjar, Clarity, FullStory, …). Page-view analytics are fine. Mask the textarea if a replay tool is installed site-wide.
- **Don't put secrets in URLs, query strings, logs or error reports.** Sentry breadcrumbs capture input values by default, so scrub them.
- **Send a strict CSP on the route** if you can, at least `script-src` without third-party tag managers.
- **Render it client-side only.** The textarea content must never reach your server (no server actions or form posts).

## 3. Vault (optional): encrypted storage on the device

```ts
import { createVault, unlockFile, seal, emptyVault } from "vault2fa";

const session = await createVault(password);              // { key (non-extractable), kdf }
let vault = emptyVault();                                  // { tokens: { [id]: {...} } }
const id = crypto.randomUUID();
vault.tokens[id] = { ...token, id, updatedAt: Date.now() };
localStorage.setItem("vault2fa:file", await seal(session, vault));

// later
const { session: s, data } = await unlockFile(localStorage.getItem("vault2fa:file")!, password);
```
Keep `session` in memory only. Deleting a token means writing a tombstone `{ id, deleted: true, updatedAt }` so that the merge propagates the delete.

## 4. Sync (optional)

```ts
import { syncVault, createCloudflareVault, cloudflareProvider, pairingCode, driveProvider } from "vault2fa";

// Cloudflare: deploy worker/ once (wrangler deploy); CORS is open, so any origin can use it
const cfg = await createCloudflareVault("https://sync.example.com"); // store cfg; show pairingCode(cfg) to the user
vault = await syncVault(cloudflareProvider(cfg), session, vault);

// Google Drive: you supply an OAuth access token with scope drive.appdata (e.g. Google Identity Services token client)
vault = await syncVault(driveProvider(async (force) => getGoogleToken(force)), session, vault);
```
`syncVault` handles pull → merge → push → retry on conflict. If a device that already has a vault connects to a target
holding a different vault, call `joinRemote(provider, session, vault, askPassword)` first (see `connectTarget()` in `app/App.js`).

The sync API is not part of the npm package. To run it in your own stack, copy `worker/index.js` from the repository:
its `handleApi(req, { db })` takes any D1-compatible database (`prepare().bind().first()/run()`).

## 5. Keeping up to date
Pin a major version (`"vault2fa": "^1.0.0"`); see the [changelog](../CHANGELOG.md). Breaking changes to the vault file format bump `v` in the file, and old files stay readable.
