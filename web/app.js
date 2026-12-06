// Reference app for the Vault2FA core (./core). Other sites (e.g. a Next.js tool page) can import ./core directly.
import {
  base32Decode, totp, remaining, parseOtpauth, validateToken, parseLines, quickCodes, formatResults,
  createVault, unlockFile, seal, open, merge, emptyVault,
  OtpError, syncVault, joinRemote, cloudflareProvider, createCloudflareVault, driveProvider, pairingCode, parsePairingCode,
} from "./core/index.js";
import { t, errText, applyI18n, setLang, lang, LANGS } from "./i18n.js";
import config from "./config.js";

const $ = (s) => document.querySelector(s);
const AUTO_LOCK_MS = 5 * 60_000;
const FILE_KEY = "vault2fa:file"; // encrypted vault file (same format as on Drive / Cloudflare / export)
const SYNC_KEY = "vault2fa:sync"; // { type: "drive" } | { type: "cloudflare", url, id, token }
let session = null; // { key, kdf } — memory only
let vault = emptyVault();
let pendingImport = []; // tokens from Quick codes waiting for the vault to be unlocked

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js");

// ---------- language & tabs ----------
$("#lang").replaceChildren(...Object.entries(LANGS).map(([v, label]) => Object.assign(document.createElement("option"), { value: v, textContent: label, selected: v === lang })));
$("#lang").addEventListener("change", (e) => {
  setLang(e.target.value);
  renderQuick();
  render();
});
applyI18n();
document.querySelectorAll("[data-needs-drive]").forEach((el) => (el.hidden = !config.googleClientId));
// Cloudflare/self-hosted sync only shows when the operator runs a sync server (config.syncUrl)
document.querySelectorAll("[data-needs-cf]").forEach((el) => (el.hidden = !config.syncUrl));
$("#restore-form").hidden = !config.googleClientId && !config.syncUrl; // nothing to restore from

function showTab(name) {
  for (const tab of ["quick", "vault"]) {
    $("#" + tab).hidden = tab !== name;
    $("#tab-" + tab).setAttribute("aria-selected", String(tab === name));
  }
  history.replaceState(null, "", name === "vault" ? "#vault" : location.pathname + location.search);
}
$("#tab-quick").addEventListener("click", () => showTab("quick"));
$("#tab-vault").addEventListener("click", () => showTab("vault"));

// ---------- quick codes (nothing stored, nothing sent) ----------
let quickEntries = [];
// never show (or store as a name) a meaningful part of a secret: the last 3 characters are enough to tell keys apart
const mask = (s) => `••••${s.slice(-3)}`;

$("#quick-input").addEventListener("input", () => {
  quickEntries = parseLines($("#quick-input").value);
  renderQuick();
});

function renderQuick() {
  $("#quick-empty").hidden = quickEntries.length > 0;
  $("#quick-results").replaceChildren(
    ...quickEntries.map((e) => {
      const li = document.createElement("li");
      if (e.error) {
        li.className = "invalid";
        li.innerHTML = `<span class="meta"><strong></strong><small class="error"></small></span>`;
        // first field only: never echo a password from "email|password|secret" lines
        const first = e.line.split("|")[0];
        li.querySelector("strong").textContent = first.length > 40 ? first.slice(0, 40) + "…" : first;
        li.querySelector("small").textContent = errText(e.error);
        return li;
      }
      li.innerHTML = `<button class="token"><span class="meta"><strong></strong><small></small></span><span class="code">······</span><span class="ring" aria-hidden="true"></span></button>`;
      li.querySelector(".token").setAttribute("aria-label", t("token.copy"));
      li.querySelector("strong").textContent = e.label || mask(e.token.secret);
      li.querySelector("small").textContent = e.label ? mask(e.token.secret) : "";
      return li;
    }),
  );
  tickQuick();
}

async function tickQuick() {
  if ($("#quick").hidden || !quickEntries.length) return;
  const results = await quickCodes(quickEntries);
  [...$("#quick-results").children].forEach((li, i) => {
    const r = results[i];
    if (r?.code) paintCode(li, r.code, r.remaining, r.token.period, r.token.digits);
  });
}

$("#quick-results").addEventListener("click", async (ev) => {
  const li = ev.target.closest("li");
  if (!li?.dataset.code) return;
  await copy(li.dataset.code, "#quick-status", t("status.copied"));
});

$("#quick-copy").addEventListener("click", async () => {
  const results = await quickCodes(quickEntries);
  const n = results.filter((r) => r.code).length;
  if (n) await copy(formatResults(results), "#quick-status", t("quick.copiedAll", { n }));
});

$("#quick-clear").addEventListener("click", () => {
  $("#quick-input").value = "";
  quickEntries = [];
  renderQuick();
  setStatus("#quick-status", "");
});

$("#quick-save").addEventListener("click", async () => {
  const tokens = quickEntries.filter((e) => !e.error).map((e) => ({ ...e.token, issuer: e.token.issuer || mask(e.token.secret) }));
  if (!tokens.length) return;
  if (session) return addTokens(tokens);
  pendingImport = tokens;
  showTab("vault");
  setStatus(localStorage.getItem(FILE_KEY) ? "#unlock-status" : "#welcome-status", t("quick.needVault", { n: tokens.length }));
});

async function addTokens(tokens) {
  const have = new Set(Object.values(vault.tokens).filter((x) => !x.deleted).map((x) => x.secret));
  const fresh = tokens.filter((x) => !have.has(x.secret));
  await mutate((all) => fresh.forEach((x) => { const id = crypto.randomUUID(); all[id] = { ...x, id, updatedAt: Date.now() }; }));
  showTab("vault");
  setStatus("#sync-status", t("quick.saved", { n: fresh.length }));
}

// ---------- storage & sync ----------
const syncCfg = () => JSON.parse(localStorage.getItem(SYNC_KEY) || "null");
const saveLocal = async () => localStorage.setItem(FILE_KEY, await seal(session, vault));

// interactive = triggered by a tap, so a Google sign-in popup is allowed
function providerFor(cfg, interactive = false) {
  if (cfg?.type === "cloudflare") return cloudflareProvider(cfg);
  if (cfg?.type === "drive") return driveProvider((force) => googleToken(force, interactive));
  return null;
}

let syncQueue = Promise.resolve();
function sync(cfg = syncCfg(), interactive = false) {
  // serialize syncs; merge the result into the *current* vault so edits made while syncing aren't dropped
  return (syncQueue = syncQueue.then(async () => {
    const provider = providerFor(cfg, interactive);
    if (!provider || !session) return setStatus("#sync-status", t("status.localOnly"));
    setStatus("#sync-status", t("status.syncing"));
    $("#quick-sync").classList.add("spin");
    const started = session;
    try {
      const synced = await syncVault(provider, started, vault);
      if (session !== started) return false; // locked or switched vault meanwhile: drop the result
      vault = merge(vault, synced);
      await saveLocal();
      render();
      setStatus("#sync-status", t("status.synced", { time: new Date().toLocaleTimeString(lang) }));
      return true;
    } catch (e) {
      // the target holds another vault (other password/device): say how to join it instead of a bare decrypt error
      if (e?.code === "DECRYPT_FAILED") return setStatus("#sync-status", t("status.otherVault"), true), false;
      setStatus("#sync-status", t("status.syncFailed", { msg: errText(e) }), true);
      return false;
    } finally {
      $("#quick-sync").classList.remove("spin");
    }
  }));
}

async function mutate(fn) {
  fn(vault.tokens);
  await saveLocal();
  render();
  sync();
}

// ---------- Google Drive auth (Google Identity Services token flow, scope drive.appdata only) ----------
let gToken = null;
const loadGis = () =>
  window.google?.accounts?.oauth2
    ? Promise.resolve()
    : new Promise((res, rej) => document.head.append(Object.assign(document.createElement("script"), { src: "https://accounts.google.com/gsi/client", onload: res, onerror: () => rej(new Error(t("status.googleLoad"))) })));

// The access token lives in memory only (~1h, cleared on lock). Getting a new one opens a Google popup, which browsers
// allow only right after a tap — so background syncs never prompt; they ask the user to tap "Sync now" instead.
async function googleToken(force = false, interactive = false) {
  if (!force && gToken && gToken.exp > Date.now()) return gToken.value;
  if (!interactive) throw new Error(t("status.googleTap"));
  await loadGis();
  return new Promise((resolve, reject) => {
    google.accounts.oauth2
      .initTokenClient({
        client_id: config.googleClientId,
        scope: "https://www.googleapis.com/auth/drive.appdata",
        callback: (r) => {
          if (r.error) return reject(new Error(r.error_description || r.error));
          gToken = { value: r.access_token, exp: Date.now() + (r.expires_in - 60) * 1000 };
          resolve(r.access_token);
        },
        error_callback: (e) => reject(new Error("Google: " + (e.message || e.type))),
      })
      .requestAccessToken({ prompt: "" });
  });
}
if (config.googleClientId) loadGis().catch(() => {}); // preload so the sign-in popup opens within the user's tap

// ---------- create / restore / unlock / lock ----------
async function busy(form, statusSel, fn) {
  const btns = form.querySelectorAll("button");
  btns.forEach((b) => (b.disabled = true));
  setStatus(statusSel, t("status.busy"));
  try {
    await fn();
    form.reset();
    setStatus(statusSel, "");
  } catch (e) {
    setStatus(statusSel, errText(e), true);
  } finally {
    btns.forEach((b) => (b.disabled = false));
  }
}

$("#create-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  busy(ev.target, "#welcome-status", async () => {
    if (f.get("password") !== f.get("confirm")) throw new Error(t("status.mismatch"));
    session = await createVault(f.get("password"));
    vault = emptyVault();
    await enterApp();
  });
});

$("#restore-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const source = ev.submitter?.value;
  busy(ev.target, "#welcome-status", async () => {
    const cfg = source === "drive" ? { type: "drive" } : trustedPairing(f.get("code") || "");
    const remote = await providerFor(cfg, true).pull();
    if (!remote.file) throw new Error(t("status.nothingThere"));
    ({ session, data: vault } = await unlockFile(remote.file, f.get("password")));
    localStorage.setItem(SYNC_KEY, JSON.stringify(cfg));
    await enterApp();
  });
});

$("#unlock-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  busy(ev.target, "#unlock-status", async () => {
    ({ session, data: vault } = await unlockFile(localStorage.getItem(FILE_KEY), f.get("password")));
    await enterApp();
  });
});

async function enterApp() {
  await saveLocal();
  show("app");
  render();
  sync(undefined, true); // still inside the unlock tap, so Drive may sign in
  if (pendingImport.length) {
    const tokens = pendingImport;
    pendingImport = [];
    await addTokens(tokens);
  }
}

function lock() {
  session = null;
  gToken = null;
  vault = emptyVault();
  keyCache.clear();
  $("#tokens").replaceChildren();
  stopScan();
  show("unlock");
}
$("#lock-btn").addEventListener("click", lock);
// shortcuts in the vault header: same actions as the ⋯ menu items
$("#quick-lock").addEventListener("click", lock);
$("#quick-sync").addEventListener("click", () => $("#sync-btn").click());

// suspended mobile PWAs run no timers, so compare timestamps on resume instead
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return (hiddenAt = Date.now());
  if (hiddenAt && Date.now() - hiddenAt > AUTO_LOCK_MS) {
    if (session) lock();
    $("#quick-clear").click(); // pasted secrets don't linger either
  }
});

// ---------- vault token list ----------
const keyCache = new Map();
const keyBytes = (secret) => keyCache.get(secret) ?? keyCache.set(secret, base32Decode(secret)).get(secret);

function liveTokens() {
  const q = $("#search").value.trim().toLowerCase();
  return Object.values(vault.tokens)
    .filter((x) => !x.deleted && usable(x) && (x.issuer + " " + x.account).toLowerCase().includes(q))
    .sort((a, b) => (a.issuer || a.account).localeCompare(b.issuer || b.account));
}

// an entry from an import/sync that cannot produce a code is hidden instead of freezing every code
function usable(x) {
  try {
    validateToken(x);
    return true;
  } catch {
    return false;
  }
}

function render() {
  if (!session) return;
  const list = liveTokens();
  $("#empty").hidden = list.length > 0;
  $("#tokens").replaceChildren(
    ...list.map((x) => {
      const li = document.createElement("li");
      li.dataset.id = x.id;
      li.innerHTML = `<button class="token"><span class="avatar" aria-hidden="true"></span><span class="meta"><strong></strong><small></small></span><span class="code">······</span><span class="ring" aria-hidden="true"></span></button><button class="del">✕</button>`;
      li.querySelector(".token").setAttribute("aria-label", t("token.copy"));
      li.querySelector(".del").setAttribute("aria-label", t("token.delete"));
      li.querySelector(".avatar").textContent = (x.issuer || x.account || "?")[0].toUpperCase();
      li.querySelector("strong").textContent = x.issuer || x.account;
      li.querySelector("small").textContent = x.issuer ? x.account : "";
      return li;
    }),
  );
  tick();
}

async function tick() {
  if (!session) return;
  const now = Date.now();
  for (const li of $("#tokens").children) {
    const x = vault.tokens[li.dataset.id];
    if (x) paintCode(li, await totp(keyBytes(x.secret), x, now), remaining(x.period, now), x.period, x.digits);
  }
}

function paintCode(li, code, left, period, digits) {
  const half = Math.ceil(digits / 2);
  li.querySelector(".code").textContent = code.slice(0, half) + " " + code.slice(half);
  li.dataset.code = code;
  const ring = li.querySelector(".ring");
  ring.textContent = left;
  ring.style.setProperty("--p", left / period);
  ring.classList.toggle("low", left <= 5);
}
setInterval(() => (tick(), tickQuick()), 1000);

$("#search").addEventListener("input", render);
$("#tokens").addEventListener("click", async (ev) => {
  const li = ev.target.closest("li");
  if (!li) return;
  if (ev.target.closest(".del")) {
    const x = vault.tokens[li.dataset.id];
    if (!confirm(t("confirm.delete", { name: x.issuer || x.account }))) return;
    return mutate((all) => (all[x.id] = { id: x.id, deleted: true, updatedAt: Date.now() }));
  }
  await copy(li.dataset.code, "#sync-status", t("status.copied"));
});

// ---------- menu: sync providers, backup ----------
$("#menu-btn").addEventListener("click", () => {
  const cfg = syncCfg();
  $("#pair-btn").hidden = cfg?.type !== "cloudflare";
  $("#unsync-btn").hidden = !cfg;
  // one sync target at a time: switching means "Turn off sync" first, so a device never silently leaves its group
  $("#cf-btn").hidden = $("#join-btn").hidden = !!cfg || !config.syncUrl;
  $("#drive-btn").hidden = !!cfg || !config.googleClientId;
  $("#menu").hidden = !$("#menu").hidden;
});
$("#menu").addEventListener("click", () => ($("#menu").hidden = true));

// A pairing code can point anywhere; joining uploads this device's tokens there. Only accept this host's own sync server.
function trustedPairing(code) {
  const cfg = parsePairingCode(code);
  if (!config.syncUrl || cfg.url !== new URL(config.syncUrl, location.href).origin) throw new OtpError("INVALID_PAIRING_CODE");
  return cfg;
}

async function connect(cfg) {
  // the target may already hold another vault (e.g. created on another device): join it, keeping this device's tokens
  ({ session, vault } = await joinRemote(providerFor(cfg, true), session, vault, () => prompt(t("prompt.joinPassword"))));
  await saveLocal();
  render();
  // only remember the provider once a first sync succeeded
  if (await sync(cfg, true)) localStorage.setItem(SYNC_KEY, JSON.stringify(cfg));
}

const guarded = (fn) => async () => {
  try {
    await fn();
  } catch (e) {
    setStatus("#sync-status", t("status.cfFailed", { msg: errText(e) }), true);
  }
};

// "Sync now" goes through connect(): if the target holds another vault, it asks for that vault's password and joins it
$("#sync-btn").addEventListener("click", guarded(async () => (syncCfg() ? connect(syncCfg()) : sync(undefined, true))));

$("#join-btn").addEventListener("click", guarded(async () => {
  const code = prompt(t("prompt.joinCode"));
  if (code) await connect(trustedPairing(code));
}));

$("#drive-btn").addEventListener("click", guarded(async () => {
  await googleToken(true, true); // must run inside the tap so the consent popup is allowed
  await connect({ type: "drive" });
}));

$("#cf-btn").addEventListener("click", guarded(async () => {
  const url = prompt(t("prompt.cfUrl"), config.syncUrl || "");
  if (!url) return;
  await connect(await createCloudflareVault(url));
  if (syncCfg()?.type === "cloudflare") await copyPairing();
}));

async function copyPairing() {
  const code = pairingCode(syncCfg());
  try {
    await navigator.clipboard.writeText(code);
    setStatus("#sync-status", t("status.pairCopied"));
  } catch {
    prompt(t("prompt.pairShow"), code); // clipboard blocked: let the user copy by hand
  }
}
$("#pair-btn").addEventListener("click", copyPairing);

$("#unsync-btn").addEventListener("click", () => {
  if (!confirm(t("confirm.unsync"))) return;
  localStorage.removeItem(SYNC_KEY);
  setStatus("#sync-status", t("status.unsynced"));
});

$("#export-btn").addEventListener("click", async () => {
  const a = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(new Blob([await seal(session, vault)], { type: "application/json" })),
    download: `vault2fa-backup-${new Date().toISOString().slice(0, 10)}.json`,
  });
  a.click();
  URL.revokeObjectURL(a.href);
});

$("#import-file").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  try {
    const text = await file.text();
    // a backup of this vault opens with the current key; one from another vault needs its own password
    const imported = await open(session, text).catch(async () => (await unlockFile(text, prompt(t("prompt.importPassword")) || "")).data);
    await mutate((all) => Object.assign(all, merge({ tokens: all }, imported).tokens));
    setStatus("#sync-status", t("status.imported"));
  } catch (e) {
    setStatus("#sync-status", t("status.importFailed", { msg: errText(e) }), true);
  }
});

// ---------- add token ----------
const dlg = $("#add-dialog");
// shortcut: no BarcodeDetector on iOS Safari/Firefox, so QR scanning is hidden there; users paste the link or type the secret. Vendor a JS QR decoder if needed.
$("#scan-area").hidden = !("BarcodeDetector" in window);

$("#add-btn").addEventListener("click", () => {
  $("#add-form").reset();
  setStatus("#add-status", "");
  dlg.showModal();
});
$("#add-cancel").addEventListener("click", () => dlg.close());
dlg.addEventListener("close", stopScan);

$("#add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const x = f.get("uri").trim()
      ? parseOtpauth(f.get("uri"))
      : validateToken({ issuer: f.get("issuer").trim(), account: f.get("account").trim(), secret: f.get("secret"), algorithm: f.get("algorithm"), digits: Number(f.get("digits")), period: Number(f.get("period")) });
    await addToken(x);
  } catch (e) {
    setStatus("#add-status", errText(e), true);
  }
});

async function addToken(x) {
  const id = crypto.randomUUID();
  await mutate((all) => (all[id] = { ...x, id, updatedAt: Date.now() }));
  dlg.close();
}

async function fromQr(source) {
  const [code] = await new BarcodeDetector({ formats: ["qr_code"] }).detect(source);
  if (!code) return false;
  await addToken(parseOtpauth(code.rawValue));
  return true;
}

let stream = null;
function stopScan() {
  stream?.getTracks().forEach((x) => x.stop());
  stream = null;
  $("#scan-video").hidden = true;
}

$("#scan-btn").addEventListener("click", async () => {
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    const video = $("#scan-video");
    video.srcObject = stream;
    video.hidden = false;
    await video.play();
    while (stream) {
      try {
        if (await fromQr(video)) break;
      } catch (e) {
        setStatus("#add-status", errText(e), true);
      }
      await new Promise((r) => setTimeout(r, 300));
    }
  } catch (e) {
    setStatus("#add-status", t("status.cameraFailed", { msg: errText(e) }), true);
  }
});

$("#qr-file").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  try {
    if (!(await fromQr(await createImageBitmap(file)))) setStatus("#add-status", t("status.qrNotFound"), true);
  } catch (e) {
    setStatus("#add-status", errText(e), true);
  }
});

// ---------- helpers ----------
function show(id) {
  for (const s of ["welcome", "unlock", "app"]) $("#" + s).hidden = s !== id;
}

function setStatus(sel, msg, isError = false) {
  const el = $(sel);
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

async function copy(text, statusSel, okMsg) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(statusSel, okMsg);
  } catch (e) {
    setStatus(statusSel, errText(e), true);
  }
}

show(localStorage.getItem(FILE_KEY) ? "unlock" : "welcome");
showTab(location.hash === "#vault" ? "vault" : "quick");
renderQuick();
