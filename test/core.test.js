import { test, expect, afterAll } from "bun:test";
import {
  base32Decode, totp, parseOtpauth, parseLines, quickCodes, formatResults, MESSAGES,
  createVault, unlockFile, seal, open, merge, emptyVault,
  syncVault, rekeyVault, joinRemote, Conflict, cloudflareProvider, createCloudflareVault, driveProvider, pairingCode, parsePairingCode,
} from "../app/core/index.js";
import { DICTIONARIES } from "../app/src/strings.js";
import { createServer } from "../server.js";

const ascii = (s) => new TextEncoder().encode(s);
const ITER = 100_000; // minimum accepted; keeps tests fast

// ---------------- OTP ----------------
// RFC 6238 Appendix B — per-algorithm seed lengths 20/32/64 bytes, 8 digits, 30s.
const SEEDS = {
  SHA1: ascii("12345678901234567890"),
  SHA256: ascii("12345678901234567890123456789012"),
  SHA512: ascii("1234567890123456789012345678901234567890123456789012345678901234"),
};
const VECTORS = [
  [59, "94287082", "46119246", "90693936"],
  [1111111109, "07081804", "68084774", "25091201"],
  [1111111111, "14050471", "67062674", "99943326"],
  [1234567890, "89005924", "91819424", "93441116"],
  [2000000000, "69279037", "90698825", "38618901"],
  [20000000000, "65353130", "77737706", "47863826"],
];

test("RFC 6238 vectors (SHA1/256/512)", async () => {
  for (const [t, ...codes] of VECTORS) {
    for (const [i, algorithm] of ["SHA1", "SHA256", "SHA512"].entries()) {
      expect(await totp(SEEDS[algorithm], { algorithm, digits: 8, period: 30 }, t * 1000)).toBe(codes[i]);
    }
  }
});

test("base32 + otpauth parsing", () => {
  expect(new TextDecoder().decode(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))).toBe("12345678901234567890");
  expect(() => base32Decode("G")).toThrow(expect.objectContaining({ code: "INVALID_SECRET" })); // half-typed: 0 bytes
  const t = parseOtpauth("otpauth://totp/ACME%20Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&digits=8&period=60&algorithm=sha256");
  expect(t).toEqual({ issuer: "ACME Co", account: "john@example.com", secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA256", digits: 8, period: 60 });
  expect(() => parseOtpauth("otpauth://totp/x?secret=not-base32!")).toThrow(expect.objectContaining({ code: "INVALID_SECRET" }));
  expect(() => parseOtpauth("otpauth://hotp/x?secret=JBSWY3DP")).toThrow(expect.objectContaining({ code: "ONLY_TOTP" }));
});

test("quick codes: line formats, label is first field only, invalid lines reported, 2fa.live-style output", async () => {
  const entries = parseLines("JBSW Y3DP EHPK 3PXP\n\nGitHub|jbswy3dpehpk3pxp\nmail@x.com|hunter2|GEZDGNBVGY3TQOJQ\nbad|not-base32!\notpauth://totp/ACME:bob?secret=JBSWY3DPEHPK3PXP&digits=8");
  expect(entries.map((e) => e.label)).toEqual(["", "GitHub", "mail@x.com", "", "ACME: bob"]);
  expect(entries[2].label).not.toContain("hunter2");
  expect(entries[3].error.code).toBe("INVALID_SECRET");
  const t = 59_000; // RFC 6238 time; 6-digit SHA1 for "JBSWY3DPEHPK3PXP" checked against totp() directly
  const results = await quickCodes(entries, t);
  const expected = await totp(base32Decode("JBSWY3DPEHPK3PXP"), { digits: 6 }, t);
  expect(results[0].code).toBe(expected);
  expect(results[1].code).toBe(expected);
  expect(results[4].code).toHaveLength(8);
  expect(results[0].remaining).toBe(1);
  expect(formatResults(results).split("\n")[1]).toBe(`GitHub|jbswy3dpehpk3pxp|${expected}`);
  expect(formatResults(results).split("\n")).toHaveLength(4); // invalid line left out
});

test("i18n: every language has every key, and every core error code is translated", () => {
  const keys = Object.keys(DICTIONARIES.en).sort();
  for (const [lang, dict] of Object.entries(DICTIONARIES)) expect([lang, Object.keys(dict).sort()]).toEqual([lang, keys]);
  for (const code of Object.keys(MESSAGES)) expect(keys).toContain("err." + code);
  // translations must keep the same {placeholders}, or t() would drop values
  const vars = (s) => (s.match(/\{\w+\}/g) || []).sort().join();
  for (const [lang, dict] of Object.entries(DICTIONARIES))
    for (const k of keys) expect([lang, k, vars(dict[k])]).toEqual([lang, k, vars(DICTIONARIES.en[k])]);
});

// ---------------- vault file ----------------
test("vault: random salt per vault, roundtrip, wrong password and tampered header fail", async () => {
  const s = await createVault("correct horse battery", ITER);
  const s2 = await createVault("correct horse battery", ITER);
  expect(s.kdf.salt).not.toBe(s2.kdf.salt);
  const v = { tokens: { x: { id: "x", secret: "JBSWY3DP", updatedAt: 1 } } };
  const file = await seal(s, v);
  expect(file).not.toBe(await seal(s, v)); // fresh IV
  expect(file).not.toContain("JBSWY3DP");
  expect((await unlockFile(file, "correct horse battery")).data).toEqual(v);
  expect(unlockFile(file, "wrong password!!")).rejects.toThrow();
  // header is authenticated: editing it breaks decryption even with the right key
  const tampered = JSON.parse(file);
  tampered.kdf.iterations = ITER + 1;
  expect(open(s, JSON.stringify(tampered))).rejects.toThrow();
  // KDF downgrade is refused before deriving
  tampered.kdf.iterations = 1000;
  expect(unlockFile(JSON.stringify(tampered), "correct horse battery")).rejects.toMatchObject({ code: "BAD_KDF" });
  expect(createVault("short", ITER)).rejects.toThrow();
});

test("merge: concurrent adds both survive, tombstone wins when newer, order-independent", () => {
  const base = { tokens: { k: { id: "k", updatedAt: 1 }, d: { id: "d", updatedAt: 1 } } };
  const devA = merge(base, { tokens: { a: { id: "a", updatedAt: 5 }, d: { id: "d", deleted: true, updatedAt: 6 } } });
  const devB = merge(base, { tokens: { b: { id: "b", updatedAt: 5 } } });
  const m = merge(devB, devA);
  expect(Object.keys(m.tokens).sort()).toEqual(["a", "b", "d", "k"]);
  expect(m.tokens.d.deleted).toBe(true);
  expect(merge(devA, devB)).toEqual(m);
});

// ---------------- generic sync loop ----------------
test("syncVault: retries on Conflict and keeps both devices' tokens", async () => {
  const s = await createVault("shared password!", ITER);
  const store = { file: null, rev: 0 };
  let injectOnce = true;
  const provider = {
    pull: async () => ({ ...store }),
    push: async (file, rev) => {
      if (injectOnce) { // another device sneaks in a write between our pull and push
        injectOnce = false;
        store.file = await seal(s, { tokens: { other: { id: "other", updatedAt: 1 } } });
        store.rev++;
      }
      if (rev !== store.rev) throw new Conflict("conflict");
      Object.assign(store, { file, rev: rev + 1 });
    },
  };
  const result = await syncVault(provider, s, { tokens: { mine: { id: "mine", updatedAt: 1 } } });
  expect(Object.keys(result.tokens).sort()).toEqual(["mine", "other"]);
  expect(Object.keys((await open(s, store.file)).tokens).sort()).toEqual(["mine", "other"]);
});

test("rekeyVault: a password change re-seals the target with the new password, keeping its tokens", async () => {
  const old = await createVault("old password!!", ITER);
  const neu = await createVault("new password!!", ITER);
  const other = await createVault("someone else's", ITER);
  const store = { file: await seal(old, { tokens: { there: { id: "there", updatedAt: 1 } } }), rev: 1 };
  const provider = { pull: async () => ({ ...store }), push: async (file, rev) => { if (rev !== store.rev) throw new Conflict(); Object.assign(store, { file, rev: rev + 1 }); } };
  const v = await rekeyVault(provider, old, neu, { tokens: { here: { id: "here", updatedAt: 1 } } });
  expect(Object.keys(v.tokens).sort()).toEqual(["here", "there"]);
  expect(Object.keys((await unlockFile(store.file, "new password!!")).data.tokens).sort()).toEqual(["here", "there"]);
  expect(unlockFile(store.file, "old password!!")).rejects.toMatchObject({ code: "DECRYPT_FAILED" });
  await rekeyVault(provider, old, neu, v); // running it again (already new) is fine
  store.file = await seal(other, { tokens: {} }); // a vault with a third password: refuse, leave it alone
  const before = store.file;
  await expect(rekeyVault(provider, old, neu, v)).rejects.toMatchObject({ code: "DECRYPT_FAILED" });
  expect(store.file).toBe(before);
});

test("joinRemote: a device with its own vault joins another vault and both end with the union", async () => {
  const mine = await createVault("my own password", ITER);
  const theirs = await createVault("their password!", ITER);
  const store = { file: await seal(theirs, { tokens: { t: { id: "t", updatedAt: 1 } } }), rev: 1 };
  const provider = { pull: async () => ({ ...store }), push: async (file, rev) => { if (rev !== store.rev) throw new Conflict(); Object.assign(store, { file, rev: rev + 1 }); } };
  const myVault = { tokens: { m: { id: "m", updatedAt: 1 } } };

  expect(joinRemote(provider, mine, myVault, async () => null)).rejects.toMatchObject({ code: "JOIN_CANCELLED" });
  expect(joinRemote(provider, mine, myVault, async () => "wrong password!")).rejects.toThrow();
  const joined = await joinRemote(provider, mine, myVault, async () => "their password!");
  expect(joined.session.kdf.salt).toBe(theirs.kdf.salt); // adopted their key
  await syncVault(provider, joined.session, joined.vault);
  const onServer = (await unlockFile(store.file, "their password!")).data;
  expect(Object.keys(onServer.tokens).sort()).toEqual(["m", "t"]);
  // same vault: no password asked
  expect((await joinRemote(provider, theirs, myVault, async () => { throw new Error("should not ask"); })).session).toBe(theirs);
});

test("pairing code roundtrip and validation", () => {
  const cfg = { type: "cloudflare", url: "https://2fa.example.workers.dev", id: "a".repeat(32), token: "b".repeat(64) };
  expect(parsePairingCode(pairingCode(cfg))).toEqual(cfg);
  expect(() => parsePairingCode("v2fa1." + btoa(JSON.stringify({ ...cfg, url: "javascript:alert(1)" })))).toThrow();
  expect(() => parsePairingCode("garbage")).toThrow();
});

// ---------------- Google Drive provider (against an in-memory fake of the Drive v3 endpoints) ----------------
function fakeDrive() {
  const files = new Map();
  let calls = 0;
  const fetchFn = async (url, opts = {}) => {
    calls++;
    const u = new URL(url);
    if (opts.headers.authorization !== "Bearer tok") return new Response("unauth", { status: 401 });
    if (u.pathname === "/drive/v3/files" && !opts.method) {
      expect(u.searchParams.get("spaces")).toBe("appDataFolder");
      return Response.json({ files: [...files.values()].map(({ id, version }) => ({ id, version })) });
    }
    if (u.pathname === "/upload/drive/v3/files" && opts.method === "POST") {
      const body = opts.body.split("\r\n\r\n")[2].split("\r\n--")[0];
      files.set("f1", { id: "f1", version: "1", body });
      return Response.json({ id: "f1" });
    }
    const id = u.pathname.split("/").pop();
    if (opts.method === "PATCH") { const f = files.get(id); f.body = opts.body; f.version = String(+f.version + 1); return Response.json({ id }); }
    if (u.searchParams.get("alt") === "media") return new Response(files.get(id).body);
    return new Response("?", { status: 400 });
  };
  return { files, fetchFn, calls: () => calls };
}

test("driveProvider: create, update, conflict detection, token refresh on 401", async () => {
  const drive = fakeDrive();
  let token = "expired";
  const p = driveProvider(async (force) => (force ? (token = "tok") : token), drive.fetchFn);
  expect(await p.pull()).toEqual({ file: null, rev: null }); // first call 401 -> refreshed token
  await p.push("FILE-1", null);
  expect(await p.pull()).toEqual({ file: "FILE-1", rev: "1" });
  expect(p.push("stale", null)).rejects.toBeInstanceOf(Conflict);
  await p.push("FILE-2", "1");
  expect(await p.pull()).toEqual({ file: "FILE-2", rev: "2" });
  expect(p.push("stale", "1")).rejects.toBeInstanceOf(Conflict);

  // end-to-end through syncVault: two devices sharing one Drive
  const s = await createVault("drive password!", ITER);
  drive.files.clear();
  await syncVault(p, s, { tokens: { a: { id: "a", updatedAt: 1 } } });
  const b = await syncVault(p, s, { tokens: { b: { id: "b", updatedAt: 1 } } });
  expect(Object.keys(b.tokens).sort()).toEqual(["a", "b"]);
});

// ---------------- sync server (same handler as the Cloudflare Worker) ----------------
const { server } = createServer({ root: "app/public", dbPath: ":memory:", port: 0, createLimit: 3 });
afterAll(() => server.stop(true));
const base = () => server.url.origin;

test("server: create slot, cloudflareProvider conflict-safe sync between two devices", async () => {
  const cfg = await createCloudflareVault(base());
  expect(cfg.id).toMatch(/^[0-9a-f]{32}$/);
  const s = await createVault("server password", ITER);
  const devA = cloudflareProvider(cfg), devB = cloudflareProvider(parsePairingCode(pairingCode(cfg)));
  expect(await devA.pull()).toEqual({ file: null, rev: 0 });
  // both read rev 0; A writes, B's stale write must 409, then syncVault merges and retries
  await devA.push(await seal(s, { tokens: { a: { id: "a", updatedAt: 1 } } }), 0);
  expect(devB.push("x", 0)).rejects.toBeInstanceOf(Conflict);
  await syncVault(devB, s, { tokens: { b: { id: "b", updatedAt: 1 } } });
  const { file } = await devA.pull();
  expect(Object.keys((await open(s, file)).tokens).sort()).toEqual(["a", "b"]);
});

test("server: auth, validation, CORS, rate limit, static safety", async () => {
  const cfg = await createCloudflareVault(base());
  const url = `${base()}/api/vaults/${cfg.id}`;
  expect((await fetch(url)).status).toBe(401);
  expect((await fetch(url, { headers: { authorization: "Bearer " + "0".repeat(64) } })).status).toBe(401);
  const auth = { authorization: "Bearer " + cfg.token };
  expect((await fetch(url, { method: "PUT", headers: auth, body: "{bad" })).status).toBe(400);
  expect((await fetch(url, { method: "PUT", headers: auth, body: JSON.stringify({ rev: 0, blob: "x".repeat(600_000) }) })).status).toBe(413);
  const pre = await fetch(url, { method: "OPTIONS" });
  expect(pre.status).toBe(204);
  expect(pre.headers.get("access-control-allow-headers")).toContain("authorization");
  // createLimit = 3 per minute: two vaults already created in this file, third allowed, fourth refused
  expect((await fetch(base() + "/api/vaults", { method: "POST" })).status).toBe(201);
  expect((await fetch(base() + "/api/vaults", { method: "POST" })).status).toBe(429);

  for (const p of ["/%2e%2e/server.js", "/..%2fpackage.json", "/_headers"]) expect((await fetch(base() + p)).status).toBe(404);
  const page = await fetch(base() + "/privacy.html");
  expect(page.status).toBe(200);
  expect(page.headers.get("content-security-policy")).toContain("script-src 'self' 'wasm-unsafe-eval' https://accounts.google.com/gsi/client");
  expect((await fetch(base() + "/robots.txt")).status).toBe(200);
});

test("worker: without a D1 binding the sync API is off and assets still serve", async () => {
  const { default: worker } = await import("../worker/index.js");
  const env = { ASSETS: { fetch: async () => new Response("page") } };
  expect((await worker.fetch(new Request("https://x.test/api/vaults", { method: "POST" }), env)).status).toBe(404);
  expect(await (await worker.fetch(new Request("https://x.test/"), env)).text()).toBe("page");
  const r = await worker.fetch(new Request("http://x.test/a?b=1"), env); // http is upgraded, localhost is not
  expect([r.status, r.headers.get("location")]).toEqual([301, "https://x.test/a?b=1"]);
  expect(await (await worker.fetch(new Request("http://localhost:8787/"), env)).text()).toBe("page");
});

test("sync: a target holding another vault fails with DECRYPT_FAILED (app then offers to join it)", async () => {
  const mine = await createVault("my-password-123", 100_000);
  const theirs = await createVault("their-password-1", 100_000);
  const file = await seal(theirs, emptyVault());
  const provider = { pull: async () => ({ file, rev: 1 }), push: async () => {} };
  const err = await syncVault(provider, mine, emptyVault()).catch((e) => e);
  expect(err.code).toBe("DECRYPT_FAILED");
});

test("untrusted input fails with OtpError codes, never raw TypeError/SyntaxError", async () => {
  const code = async (fn) => { try { await fn(); } catch (e) { return e.code; } };
  expect(await code(() => parseOtpauth("not a uri"))).toBe("NOT_OTPAUTH");
  expect(await code(() => parseOtpauth("otpauth://totp/%E0?secret=JBSWY3DPEHPK3PXP"))).toBe("NOT_OTPAUTH");
  expect(await code(() => unlockFile("{oops", "x".repeat(10)))).toBe("DECRYPT_FAILED");
  expect(await code(() => unlockFile(JSON.stringify({ kdf: { alg: "PBKDF2-SHA256", iterations: ITER, salt: "@@" }, iv: "", ct: "" }), "x".repeat(10)))).toBe("BAD_KDF");
  const s = await createVault("correct horse", ITER);
  expect(await code(() => open(s, "null"))).toBe("DECRYPT_FAILED");
  expect(await code(() => parsePairingCode("v2fa1." + btoa(JSON.stringify({ url: "https://", id: "a".repeat(32), token: "b".repeat(64) }))))).toBe("INVALID_PAIRING_CODE");
});

test("vault: large vaults seal, and opened data drops entries merge cannot order", async () => {
  const s = await createVault("correct horse", ITER);
  const good = { id: "g", updatedAt: 1, issuer: "A", account: "", secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30 };
  const tokens = { g: good, bad: { ...good, id: "bad", updatedAt: "soon" }, gone: { id: "gone", updatedAt: 2, deleted: true } };
  for (let i = 0; i < 2000; i++) tokens["t" + i] = { ...good, id: "t" + i };
  const back = await open(s, await seal(s, { tokens }));
  expect(Object.keys(back.tokens).length).toBe(2002);
  expect(back.tokens.bad).toBeUndefined();
  expect(back.tokens.gone.deleted).toBe(true);
});
