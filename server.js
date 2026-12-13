// Self-host without Cloudflare: same API handler as the Worker, on Bun + SQLite. `bun start`
import { Database } from "bun:sqlite";
import { join, resolve, sep } from "node:path";
import { readFileSync } from "node:fs";
import { handleApi } from "./worker/index.js";

const HEADERS = join(import.meta.dir, "app", "public", "_headers");
const SITE = join(import.meta.dir, "dist"); // the built website: npm run deploy, or node scripts/build.mjs

// Minimal D1 shim over bun:sqlite: prepare(sql).bind(...).first() / .run()
const d1 = (db) => ({
  prepare(sql) {
    const q = db.query(sql);
    const bound = (args) => ({ first: async () => q.get(...args) ?? null, run: async () => ({ meta: { changes: q.run(...args).changes } }) });
    return { bind: (...args) => bound(args), ...bound([]) };
  },
});

// Reuse the "/*" block of app/public/_headers (Cloudflare's format) so both deployments send the same CSP.
const STATIC_HEADERS = Object.fromEntries(
  readFileSync(HEADERS, "utf8").split("\n").filter((l) => /^\s+\S+:/.test(l)).map((l) => l.trim().split(/:\s*(.*)/s).slice(0, 2)),
);

export function createServer({ root = SITE, dbPath = "data.sqlite", port = 8787, hostname, createLimit = 5, trustProxy = process.env.TRUST_PROXY === "1" } = {}) {
  const sqlite = new Database(dbPath, { create: true });
  sqlite.run("PRAGMA journal_mode = WAL");
  const db = d1(sqlite);

  // shortcut: in-memory per-IP limiter, single process only; put a proxy limiter in front if you scale out.
  const hits = new Map();
  const allow = (ip) => {
    const now = Date.now();
    const h = (hits.get(ip) ?? []).filter((t) => now - t < 60_000);
    if (hits.size > 10_000) hits.clear(); // bound memory when many distinct IPs (IPv6) show up
    hits.set(ip, [...h, now]);
    return h.length < createLimit;
  };

  const server = Bun.serve({
    port,
    hostname,
    maxRequestBodySize: 1024 * 1024,
    async fetch(req, srv) {
      const url = new URL(req.url);
      if (url.pathname.startsWith("/api/")) {
        // behind a reverse proxy every request shares the proxy's IP; TRUST_PROXY=1 uses the client IP it forwards
        const ip = (trustProxy && req.headers.get("x-forwarded-for")?.split(",").at(-1).trim()) || srv.requestIP(req)?.address || "?";
        return handleApi(req, { db, allowCreate: async () => allow(ip) });
      }
      let full;
      try {
        full = resolve(root, "." + decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname));
      } catch {
        return new Response("Bad request", { status: 400 });
      }
      if (!full.startsWith(resolve(root) + sep) || full.endsWith(sep + "_headers")) return new Response("Not found", { status: 404 });
      const file = Bun.file(full);
      if (!(await file.exists())) return new Response("Not found", { status: 404 });
      return new Response(file, { headers: STATIC_HEADERS });
    },
  });
  return { server, db: sqlite };
}

if (import.meta.main) {
  const { server } = createServer({ dbPath: process.env.DB_PATH, port: Number(process.env.PORT) || 8787 });
  console.log(`Vault2FA đang chạy tại ${server.url}`);
}
