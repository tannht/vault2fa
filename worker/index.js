// Sync API — a dumb store for encrypted vault files. Runs on Cloudflare Workers + D1, or under Bun via server.js.
//   POST /api/vaults            -> 201 { id, token }            (new empty vault slot)
//   GET  /api/vaults/:id        -> { rev, blob }                 (Authorization: Bearer <token>)
//   PUT  /api/vaults/:id {rev, blob} -> { rev } | 409 conflict   (optimistic concurrency)
// The server never sees passwords or secrets; a stolen DB yields only ciphertext + token hashes.

const MAX_BODY = 512 * 1024;
const CORS = {
  "access-control-allow-origin": "*", // bearer-token auth, no cookies, so any PWA origin may talk to this server
  "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
  "access-control-allow-headers": "authorization, content-type",
  "access-control-max-age": "86400",
};
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { ...CORS, "content-type": "application/json", "cache-control": "no-store" } });
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

// Created on first use, so a fresh D1 database needs no manual migration step.
const SCHEMA = `CREATE TABLE IF NOT EXISTS vaults (
  id TEXT PRIMARY KEY,          -- random 128-bit hex
  token_hash TEXT NOT NULL,     -- sha256(bearer token) hex; the token itself is never stored
  rev INTEGER NOT NULL DEFAULT 0,
  blob TEXT,                    -- encrypted vault file (opaque to the server)
  updated_at INTEGER)`;
const ready = new WeakSet();
async function ensureSchema(db) {
  if (!ready.has(db)) {
    await db.prepare(SCHEMA).run();
    ready.add(db);
  }
}

// db: D1-compatible (prepare().bind().first()/run()). allowCreate(ip): resolves false to rate-limit vault creation.
export async function handleApi(req, { db, allowCreate = async () => true }) {
  const url = new URL(req.url);
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  await ensureSchema(db);

  if (url.pathname === "/api/vaults" && req.method === "POST") {
    if (!(await allowCreate(req.headers.get("cf-connecting-ip") || "local"))) return json({ error: "Quá nhiều yêu cầu, thử lại sau" }, 429);
    const id = randomHex(16), token = randomHex(32);
    await db.prepare("INSERT INTO vaults (id, token_hash, rev, updated_at) VALUES (?, ?, 0, ?)").bind(id, await sha256(token), Date.now()).run();
    return json({ id, token }, 201);
  }

  const m = /^\/api\/vaults\/([0-9a-f]{32})$/.exec(url.pathname);
  if (!m) return json({ error: "Not found" }, 404);
  const token = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.get("authorization") || "")?.[1];
  const row = token && (await db.prepare("SELECT token_hash, rev, blob FROM vaults WHERE id = ?").bind(m[1]).first());
  // tokens are random 256-bit values, so comparing their hashes leaks nothing useful through timing
  if (!row || row.token_hash !== (await sha256(token))) return json({ error: "Không có quyền truy cập vault này" }, 401);

  if (req.method === "GET") return json({ rev: row.rev, blob: row.blob });
  if (req.method === "PUT") {
    const text = await req.text();
    if (new TextEncoder().encode(text).length > MAX_BODY) return json({ error: "Vault quá lớn" }, 413);
    let body;
    try { body = JSON.parse(text); } catch { return json({ error: "JSON không hợp lệ" }, 400); }
    if (!Number.isInteger(body.rev) || typeof body.blob !== "string") return json({ error: "Dữ liệu không hợp lệ" }, 400);
    const r = await db.prepare("UPDATE vaults SET blob = ?, rev = rev + 1, updated_at = ? WHERE id = ? AND rev = ?").bind(body.blob, Date.now(), m[1], body.rev).run();
    return r.meta.changes ? json({ rev: body.rev + 1 }) : json({ error: "conflict" }, 409);
  }
  return json({ error: "Method not allowed" }, 405);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    // plain http breaks WebCrypto, the service worker and Google sign-in (origin_mismatch): always upgrade
    if (url.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
      url.protocol = "https:";
      return Response.redirect(url.href, 301);
    }
    if (url.pathname.startsWith("/api/")) {
      // no D1 binding = static-only deploy (Quick codes, local vault, Drive): no hosted sync for strangers
      if (!env.DB) return Response.json({ error: "sync disabled on this host" }, { status: 404 });
      // CREATE_LIMIT is an optional Workers rate-limit binding (see wrangler.toml)
      const allowCreate = env.CREATE_LIMIT ? async (ip) => (await env.CREATE_LIMIT.limit({ key: ip })).success : undefined;
      return handleApi(req, { db: env.DB, allowCreate });
    }
    return env.ASSETS.fetch(req); // the PWA in ./web, with headers from web/_headers
  },
};
