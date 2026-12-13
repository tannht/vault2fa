import { OtpError } from "./errors.js";
// Sync providers only move the opaque encrypted vault file around. Interface:
//   pull()            -> { file: string|null, rev }
//   push(file, rev)   -> resolves, or throws Conflict if the remote changed since `rev`
// Add a provider (WebDAV, S3, Dropbox…) by implementing those two functions.
import { merge, seal, open, unlockFile } from "./vault.js";

export class Conflict extends Error {}

export async function syncVault(provider, session, vault) {
  for (let i = 0; i < 3; i++) {
    const remote = await provider.pull();
    if (remote.file) vault = merge(vault, await open(session, remote.file));
    try {
      await provider.push(await seal(session, vault), remote.rev);
      return vault;
    } catch (e) {
      if (!(e instanceof Conflict)) throw e; // another device wrote first: pull, merge, retry
    }
  }
  throw new OtpError("SYNC_CONFLICT");
}

// Changing the password: replace the target's file with one sealed by the new session, after merging what is there
// (sealed with the old password, or already with the new one if a retry or another device got there first).
// Throws DECRYPT_FAILED if the target holds a vault with yet another password, so the caller changes nothing.
export async function rekeyVault(provider, oldSession, newSession, vault) {
  for (let i = 0; i < 3; i++) {
    const remote = await provider.pull();
    if (remote.file) vault = merge(vault, await open(oldSession, remote.file).catch(() => open(newSession, remote.file)));
    try {
      await provider.push(await seal(newSession, vault), remote.rev);
      return vault;
    } catch (e) {
      if (!(e instanceof Conflict)) throw e;
    }
  }
  throw new OtpError("SYNC_CONFLICT");
}

// Joining a sync target that already holds a *different* vault (another salt/password):
// unlock that vault with its password, fold this device's tokens into it, and adopt its key.
export async function joinRemote(provider, session, vault, askPassword) {
  const remote = await provider.pull();
  if (!remote.file) return { session, vault };
  try {
    await open(session, remote.file);
    return { session, vault }; // same vault, normal sync will merge
  } catch {
    const password = await askPassword();
    if (!password) throw new OtpError("JOIN_CANCELLED");
    const theirs = await unlockFile(remote.file, password);
    return { session: theirs.session, vault: merge(theirs.data, vault) };
  }
}

async function check(res) {
  if (res.status === 409) throw new Conflict("conflict");
  if (!res.ok) throw new OtpError("HTTP_ERROR", `${res.status} ${(await res.text()).slice(0, 200)}`);
  return res;
}

// ---------- Cloudflare Worker (or self-hosted Bun server), see worker/index.js ----------
export async function createCloudflareVault(url) {
  const base = new URL(url).origin;
  const { id, token } = await (await check(await fetch(base + "/api/vaults", { method: "POST" }))).json();
  return { type: "cloudflare", url: base, id, token };
}

export function cloudflareProvider({ url, id, token }) {
  const endpoint = `${url}/api/vaults/${id}`;
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  return {
    async pull() {
      const { rev, blob } = await (await check(await fetch(endpoint, { headers }))).json();
      return { file: blob, rev };
    },
    async push(file, rev) {
      await check(await fetch(endpoint, { method: "PUT", headers, body: JSON.stringify({ rev, blob: file }) }));
    },
  };
}

// Pairing code = everything a new device needs to reach the (still encrypted) vault on Cloudflare.
export const pairingCode = ({ url, id, token }) => "v2fa1." + btoa(JSON.stringify({ url, id, token })).replace(/=+$/, "");
export function parsePairingCode(code) {
  let cfg;
  try {
    cfg = JSON.parse(atob(/^v2fa1\.([A-Za-z0-9+/]+)$/.exec(String(code).trim())[1]));
  } catch {
    throw new OtpError("INVALID_PAIRING_CODE");
  }
  const { url, id, token } = cfg || {};
  let origin;
  try {
    origin = new URL(url).origin;
  } catch {}
  if (!/^https?:\/\//.test(url) || !origin || !/^[0-9a-f]{32}$/.test(id) || !/^[0-9a-f]{64}$/.test(token)) throw new OtpError("INVALID_PAIRING_CODE");
  return { type: "cloudflare", url: origin, id, token };
}

// ---------- Google Drive (hidden appDataFolder; scope drive.appdata) ----------
const DRIVE = "https://www.googleapis.com";
const FILE_NAME = "vault2fa.json";

export function driveProvider(getToken, fetchFn = fetch) {
  // a stalled request must fail, not hang: syncs run one at a time, so one hang would block every later sync
  const send = async (path, opts, token) => fetchFn(DRIVE + path, { ...opts, signal: AbortSignal.timeout?.(30000), headers: { ...opts.headers, authorization: `Bearer ${token}` } });
  const call = async (path, opts = {}) => {
    let res = await send(path, opts, await getToken());
    if (res.status === 401) res = await send(path, opts, await getToken(true));
    return check(res);
  };
  const find = async () => {
    const q = encodeURIComponent(`name='${FILE_NAME}'`);
    const { files } = await (await call(`/drive/v3/files?spaces=appDataFolder&q=${q}&orderBy=createdTime&fields=files(id,version)`)).json();
    return files[0] || null; // oldest first: if a list lag ever created a duplicate, every device still picks the same file
  };
  return {
    async pull() {
      const meta = await find();
      if (!meta) return { file: null, rev: null };
      return { file: await (await call(`/drive/v3/files/${meta.id}?alt=media`)).text(), rev: meta.version };
    },
    async push(file, rev) {
      // shortcut: Drive has no compare-and-swap, so this check-then-write leaves a sub-second race between devices; the next sync merges, unless both wrote in that same window.
      const meta = await find();
      if ((meta?.version ?? null) !== rev) throw new Conflict("conflict");
      if (meta) return call(`/upload/drive/v3/files/${meta.id}?uploadType=media`, { method: "PATCH", headers: { "content-type": "application/json" }, body: file });
      const boundary = "v2fa" + crypto.randomUUID();
      const body = `--${boundary}\r\ncontent-type: application/json\r\n\r\n${JSON.stringify({ name: FILE_NAME, parents: ["appDataFolder"] })}\r\n--${boundary}\r\ncontent-type: application/json\r\n\r\n${file}\r\n--${boundary}--`;
      return call("/upload/drive/v3/files?uploadType=multipart", { method: "POST", headers: { "content-type": `multipart/related; boundary=${boundary}` }, body });
    },
  };
}
