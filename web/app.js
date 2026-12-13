// Reference app for the Vault2FA core (./core). Other sites (e.g. a Next.js tool page) can import ./core directly.
import {
  base32Decode, totp, remaining, parseOtpauth, validateToken, parseLines, quickCodes, formatResults,
  createVault, unlockFile, seal, open, merge, emptyVault,
  OtpError, syncVault, cloudflareProvider, createCloudflareVault, driveProvider, pairingCode, parsePairingCode,
} from "./core/index.js";
import { t, errText, applyI18n, setLang, lang, LANGS } from "./i18n.js";
import config from "./config.js";

const $ = (s) => document.querySelector(s);
const AUTO_LOCK_MS = 5 * 60_000;
const FILE_KEY = "vault2fa:file"; // encrypted copy of the accounts on this device
const SYNC_KEY = "vault2fa:sync"; // { type: "drive" } | { type: "cloudflare", url, id, token }
const NUDGE_KEY = "vault2fa:nudge-off";
const DEVICE_KDF = { alg: "DEVICE" }; // marks a file sealed with this device's random key (never leaves the device)

// Two keys, one idea for the user ("backup password"):
//  local  – seals the copy in localStorage: this device's random key, or the backup password when "Require password" is on
//  backup – password session for Google Drive / sync server / backup files; null until the user creates a backup password
let local = null;
let backup = null;
let vault = emptyVault();
let lastSync = 0;
const lockMode = () => !!local && local.kdf.alg !== "DEVICE";

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js");

// ---------- keys kept by the browser (IndexedDB stores CryptoKeys as non-extractable objects) ----------
function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("vault2fa", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onerror = () => reject(req.error);
    req.onsuccess = () => {
      const tx = req.result.transaction("keys", mode);
      const r = fn(tx.objectStore("keys"));
      tx.oncomplete = () => (req.result.close(), resolve(r.result));
      tx.onerror = () => reject(tx.error);
    };
  });
}
const keyGet = (k) => idb("readonly", (s) => s.get(k));
const keyPut = (k, v) => idb("readwrite", (s) => s.put(v, k));
const keyDel = (k) => idb("readwrite", (s) => s.delete(k));

async function newDeviceKey() {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  try {
    await keyPut("device", key);
  } catch {
    setStatus("#status", t("status.noStorage"), true); // codes still work until the page closes
  }
  return { key, kdf: DEVICE_KDF };
}

const saveLocal = async () => localStorage.setItem(FILE_KEY, await seal(local, vault));

async function setBackup(s) {
  backup = s;
  if (lockMode()) local = s; // one password for everything when the app is locked
  else await keyPut("backup", s).catch(() => {}); // not kept: asked again after a reload
}

// The backup password is asked for only when it is first needed (backup, export, app lock).
async function ensureBackup() {
  if (backup) return backup;
  const s = await askPassword("new", (pw) => createVault(pw));
  if (!s) throw new OtpError("JOIN_CANCELLED");
  await setBackup(s);
  return s;
}

// ---------- start ----------
async function start() {
  const file = localStorage.getItem(FILE_KEY);
  let kdf = null;
  try {
    kdf = file && JSON.parse(file).kdf;
  } catch {}
  if (kdf && kdf.alg !== "DEVICE") return show("unlock"); // password-protected copy
  const key = file && (await keyGet("device").catch(() => null));
  if (key) {
    try {
      local = { key, kdf: DEVICE_KDF };
      vault = await open(local, file);
      backup = (await keyGet("backup").catch(() => null)) || null;
      return enter();
    } catch {}
  }
  if (file) {
    // the browser dropped this device's key: keep the unreadable copy aside instead of overwriting it
    localStorage.setItem(FILE_KEY + ":unreadable", file);
    setStatus("#status", t("status.reset"), true);
  }
  local = await newDeviceKey();
  vault = emptyVault();
  await saveLocal();
  enter();
}

function enter() {
  show("home");
  render();
  sync();
}

$("#unlock").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  form.querySelector("button").disabled = true;
  setStatus("#unlock-status", t("status.busy"));
  try {
    const r = await unlockFile(localStorage.getItem(FILE_KEY), form.password.value);
    local = backup = r.session;
    vault = r.data;
    form.reset();
    setStatus("#unlock-status", "");
    show("home");
    render();
    sync(); // unlocking takes seconds, so the tap can no longer open a Google popup: an expired sign-in shows "tap the cloud"
  } catch (e) {
    setStatus("#unlock-status", errText(e), true);
  } finally {
    form.querySelector("button").disabled = false;
  }
});

function lock() {
  local = backup = null;
  gToken = null;
  vault = emptyVault();
  keyCache.clear();
  $("#tokens").replaceChildren();
  stopScan();
  $("#settings-dialog").close();
  show("unlock");
}

// suspended mobile PWAs run no timers, so compare timestamps on resume instead
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return (hiddenAt = Date.now());
  if (hiddenAt && Date.now() - hiddenAt > AUTO_LOCK_MS) {
    if (lockMode()) lock();
    clearQuick(); // pasted keys don't linger either
  }
});

// ---------- language ----------
$("#lang").replaceChildren(...Object.entries(LANGS).map(([v, label]) => Object.assign(document.createElement("option"), { value: v, textContent: label, selected: v === lang })));
$("#lang").addEventListener("change", (e) => {
  setLang(e.target.value);
  renderQuick();
  render();
});
applyI18n();
const canScan = "BarcodeDetector" in window; // shortcut: no BarcodeDetector on iOS Safari/Firefox; users type the key there
document.querySelectorAll("[data-needs-drive]").forEach((el) => (el.hidden = !config.googleClientId));
document.querySelectorAll("[data-needs-scan]").forEach((el) => (el.hidden = !canScan));
if (!canScan) $("#empty-text").dataset.i18n = "empty.textNoScan", applyI18n();

// ---------- account list ----------
const keyCache = new Map();
const keyBytes = (secret) => keyCache.get(secret) ?? keyCache.set(secret, base32Decode(secret)).get(secret);

// an entry from an import/sync that cannot produce a code is hidden instead of freezing every code
function usable(x) {
  try {
    validateToken(x);
    return true;
  } catch {
    return false;
  }
}
const accounts = () => Object.values(vault.tokens).filter((x) => !x.deleted && usable(x));

function render() {
  if (!local) return;
  const all = accounts();
  const q = $("#search").value.trim().toLowerCase();
  const list = all
    .filter((x) => (x.issuer + " " + x.account).toLowerCase().includes(q))
    .sort((a, b) => (a.issuer || a.account).localeCompare(b.issuer || b.account));
  $("#search").hidden = all.length < 6;
  $("#empty").hidden = all.length > 0;
  $("#fab").hidden = all.length === 0;
  $("#nudge").hidden = !all.length || !!syncCfg() || localStorage.getItem(NUDGE_KEY) === "1";
  $("#tokens").replaceChildren(
    ...list.map((x) => {
      const li = document.createElement("li");
      li.dataset.id = x.id;
      li.innerHTML = `<button class="token"><span class="avatar" aria-hidden="true"></span><span class="meta"><strong></strong><small></small></span><span class="code">······</span><span class="ring" aria-hidden="true"></span></button><button class="del">✕</button>`;
      li.querySelector(".token").setAttribute("aria-label", t("token.copy"));
      li.querySelector(".del").setAttribute("aria-label", t("token.delete"));
      li.querySelector(".avatar").textContent = String(x.issuer || x.account || "?")[0].toUpperCase();
      li.querySelector("strong").textContent = x.issuer || x.account;
      li.querySelector("small").textContent = x.issuer ? x.account : "";
      return li;
    }),
  );
  renderChip();
  tick();
}

async function tick() {
  if (!local) return;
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
  await copy(li.dataset.code, "#status", t("status.copied"));
});

async function mutate(fn) {
  fn(vault.tokens);
  await saveLocal();
  render();
  sync();
}

async function addTokens(tokens) {
  const have = new Set(accounts().map((x) => x.secret));
  const fresh = tokens.filter((x) => !have.has(x.secret));
  await mutate((all) => fresh.forEach((x) => { const id = crypto.randomUUID(); all[id] = { ...x, id, updatedAt: Date.now() }; }));
  return fresh.length;
}

// ---------- add account ----------
const dlg = $("#add-dialog");
function openAdd(focus) {
  $("#add-form").reset();
  setStatus("#add-status", "");
  dlg.showModal();
  if (focus === "scan") $("#scan-btn").click();
  else $("#add-form").key.focus();
}
$("#fab").addEventListener("click", () => openAdd());
$("#empty-scan").addEventListener("click", () => openAdd("scan"));
$("#empty-key").addEventListener("click", () => openAdd("key"));
$("#add-cancel").addEventListener("click", () => dlg.close());
dlg.addEventListener("close", stopScan);

// a pasted otpauth:// link fills in the name
$("#add-form").key.addEventListener("input", (ev) => {
  const v = ev.target.value.trim();
  if (!v.startsWith("otpauth://")) return;
  try {
    const x = parseOtpauth(v);
    if (!$("#add-form").issuer.value) $("#add-form").issuer.value = x.issuer || x.account;
  } catch {}
});

$("#add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const key = f.get("key").trim();
  const name = f.get("issuer").trim();
  try {
    const x = key.startsWith("otpauth://")
      ? { ...parseOtpauth(key), ...(name && { issuer: name }) }
      : validateToken({ issuer: name, account: f.get("account").trim(), secret: key, algorithm: f.get("algorithm"), digits: Number(f.get("digits")), period: Number(f.get("period")) });
    await addAccount(x);
  } catch (e) {
    setStatus("#add-status", errText(e), true);
  }
});

async function addAccount(x) {
  const id = crypto.randomUUID();
  await mutate((all) => (all[id] = { ...x, id, updatedAt: Date.now() }));
  dlg.close();
  setStatus("#status", t("status.added", { name: x.issuer || x.account }));
}

async function fromQr(source) {
  const [code] = await new BarcodeDetector({ formats: ["qr_code"] }).detect(source);
  if (!code) return false;
  await addAccount(parseOtpauth(code.rawValue)); // a scanned code is saved right away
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

// ---------- code without saving (nothing stored, nothing sent) ----------
let quickEntries = [];
// never show (or store as a name) a meaningful part of a secret: the last 3 characters are enough to tell keys apart
const mask = (s) => `••••${s.slice(-3)}`;

// "code without saving" has its own address, /#quick, so it can be bookmarked or opened from the home screen
const quickOn = () => location.hash === "#quick";
function showQuick(on) {
  dlg.close();
  if (on) location.hash = "quick";
  else if (quickOn()) history.replaceState(null, "", location.pathname + location.search);
  route();
}
function route() {
  show(screen);
  if (quickOn()) $("#quick-input").focus();
  else clearQuick();
}
window.addEventListener("hashchange", route);
document.querySelectorAll(".quick-open").forEach((b) => b.addEventListener("click", () => showQuick(true)));
$("#quick-back").addEventListener("click", () => showQuick(false));

function clearQuick() {
  $("#quick-input").value = "";
  quickEntries = [];
  renderQuick();
  setStatus("#quick-status", "");
}

$("#quick-input").addEventListener("input", () => {
  quickEntries = parseLines($("#quick-input").value);
  renderQuick();
});

function renderQuick() {
  $("#quick-empty").hidden = quickEntries.length > 0;
  $("#quick-actions").hidden = !quickEntries.some((e) => !e.error); // nothing to copy or save yet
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
  if (li?.dataset.code) await copy(li.dataset.code, "#quick-status", t("status.copied"));
});

$("#quick-copy").addEventListener("click", async () => {
  const results = await quickCodes(quickEntries);
  const n = results.filter((r) => r.code).length;
  if (n) await copy(formatResults(results), "#quick-status", t("quick.copiedAll", { n }));
});

$("#quick-save").addEventListener("click", async () => {
  const tokens = quickEntries.filter((e) => !e.error).map((e) => ({ ...e.token, issuer: e.token.issuer || e.label || mask(e.token.secret) }));
  if (!tokens.length || !local) return;
  const n = await addTokens(tokens);
  showQuick(false);
  setStatus("#status", t("quick.added", { n }));
});

// ---------- backup & sync ----------
const syncCfg = () => JSON.parse(localStorage.getItem(SYNC_KEY) || "null");

// interactive = triggered by a tap, so a Google sign-in popup is allowed
function providerFor(cfg, interactive = false) {
  if (cfg?.type === "cloudflare") return cloudflareProvider(cfg);
  if (cfg?.type === "drive") return driveProvider((force) => googleToken(force, interactive));
  return null;
}

let syncQueue = Promise.resolve();
let chip = { state: "", msg: "" };
function sync(cfg = syncCfg(), interactive = false) {
  // serialize syncs; merge the result into the *current* vault so edits made while syncing aren't dropped
  return (syncQueue = syncQueue.then(async () => {
    const provider = providerFor(cfg, interactive);
    if (!provider || !backup) return renderChip(), false;
    setChip("syncing", t("status.syncing"));
    const started = backup;
    try {
      const synced = await syncVault(provider, started, vault);
      if (backup !== started) return false; // locked or switched backup meanwhile: drop the result
      vault = merge(vault, synced);
      await saveLocal();
      lastSync = Date.now();
      render();
      setChip("ok", t("status.synced", { time: new Date(lastSync).toLocaleTimeString(lang) }));
      return true;
    } catch (e) {
      // background syncs can't open Google's popup: show a quiet "tap to sync" state instead of an error
      if (e?.needsTap) return setChip("tap", t("sync.signin")), false;
      setChip("error", e?.code === "DECRYPT_FAILED" ? t("sync.otherVault") : t("status.syncFailed", { msg: errText(e) }));
      return false;
    }
  }));
}

function setChip(state, msg) {
  chip = { state, msg };
  renderChip();
  if (state === "error") setStatus("#status", msg, true);
}
function renderChip() {
  const b = $("#sync-chip");
  b.hidden = !syncCfg() || !local;
  b.className = "icon ghost " + chip.state;
  b.title = chip.msg || t("backup.now");
}

// Connect this device to a backup target. If the target already holds a backup made elsewhere,
// ask for its password and combine it with this device (this is also how a new device restores).
async function connectTarget(cfg) {
  const remote = await providerFor(cfg, true).pull();
  const sameBackup = remote.file && backup && (await open(backup, remote.file).then(() => true, () => false));
  if (remote.file && !sameBackup) {
    const theirs = await askPassword("existing", (pw) => unlockFile(remote.file, pw));
    if (!theirs) throw new OtpError("JOIN_CANCELLED");
    vault = merge(theirs.data, vault);
    await setBackup(theirs.session);
  } else await ensureBackup();
  await saveLocal();
  render();
  // only remember the target once a first sync succeeded
  if (await sync(cfg, true)) localStorage.setItem(SYNC_KEY, JSON.stringify(cfg));
  render();
}

const action = (fn) => async () => {
  try {
    await fn();
  } catch (e) {
    if (e?.code !== "JOIN_CANCELLED") setStatus("#status", t("status.cfFailed", { msg: errText(e) }), true);
  }
};

const driveFlow = action(async () => {
  $("#settings-dialog").close();
  await googleToken(false, true); // must run inside the tap so the consent popup is allowed
  await connectTarget({ type: "drive" });
});
$("#empty-restore").addEventListener("click", driveFlow);
$("#nudge-btn").addEventListener("click", () => (config.googleClientId ? driveFlow() : openSettings()));
$("#s-drive").addEventListener("click", driveFlow);

// "Sync now" re-checks the target: a sign-in or another device's new password is handled here
const syncNow = action(async () => {
  $("#settings-dialog").close();
  const cfg = syncCfg();
  if (!cfg) return;
  if (cfg.type === "drive") await googleToken(false, true);
  await connectTarget(cfg);
});
$("#sync-chip").addEventListener("click", syncNow);
$("#s-now").addEventListener("click", syncNow);

$("#s-off").addEventListener("click", () => {
  if (!confirm(t("confirm.backupOff"))) return;
  localStorage.removeItem(SYNC_KEY);
  chip = { state: "", msg: "" };
  renderSettings();
  render();
  setStatus("#status", t("status.backupOff"));
});

// ---------- Cloudflare / own sync server (only when the operator sets config.syncUrl) ----------
// A pairing code can point anywhere; joining uploads this device's codes there. Only accept this host's own sync server.
function trustedPairing(code) {
  const cfg = parsePairingCode(code);
  if (!config.syncUrl || cfg.url !== new URL(config.syncUrl, location.href).origin) throw new OtpError("INVALID_PAIRING_CODE");
  return cfg;
}
$("#s-join").addEventListener("click", action(async () => {
  const code = prompt(t("prompt.joinCode"));
  if (!code) return;
  $("#settings-dialog").close();
  await connectTarget(trustedPairing(code));
}));
$("#s-cf").addEventListener("click", action(async () => {
  const url = prompt(t("prompt.cfUrl"), config.syncUrl || "");
  if (!url) return;
  $("#settings-dialog").close();
  await connectTarget(await createCloudflareVault(url));
  if (syncCfg()?.type === "cloudflare") await copyPairing();
}));
async function copyPairing() {
  const code = pairingCode(syncCfg());
  try {
    await navigator.clipboard.writeText(code);
    setStatus("#status", t("status.pairCopied"));
  } catch {
    prompt(t("prompt.pairShow"), code); // clipboard blocked: let the user copy by hand
  }
}
$("#s-pair").addEventListener("click", () => ($("#settings-dialog").close(), copyPairing()));

// ---------- Google Drive auth (Google Identity Services token flow, scope drive.appdata only) ----------
let gToken = null;
const loadGis = () =>
  window.google?.accounts?.oauth2
    ? Promise.resolve()
    : new Promise((res, rej) => document.head.append(Object.assign(document.createElement("script"), { src: "https://accounts.google.com/gsi/client", onload: res, onerror: () => rej(new Error(t("status.googleLoad"))) })));

// The access token lives in memory only (~1h). Getting a new one opens a Google popup, which browsers allow only
// right after a tap — so background syncs never prompt; the cloud button turns red and asks for a tap instead.
async function googleToken(force = false, interactive = false) {
  if (!force && gToken && gToken.exp > Date.now()) return gToken.value;
  if (!interactive) throw Object.assign(new Error(t("sync.signin")), { needsTap: true });
  await loadGis();
  return new Promise((resolve, reject) => {
    // Google often never reports a popup that was closed or left (mobile tabs especially), which would leave the
    // sync spinning and every later sync queued behind it: give up when this page is back without a token, or after 2 min.
    let done = false;
    const finish = (fn, v) => done || ((done = true), window.removeEventListener("focus", onFocus), clearTimeout(timer), fn(v));
    const cancelled = () => finish(reject, Object.assign(new Error(t("sync.signin")), { needsTap: true }));
    const onFocus = () => setTimeout(cancelled, 3000); // a granted token arrives before the popup closes
    const timer = setTimeout(cancelled, 120000);
    window.addEventListener("focus", onFocus);
    const ok = resolve, fail = reject;
    resolve = (v) => finish(ok, v);
    reject = (e) => finish(fail, e);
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

// ---------- settings ----------
function openSettings() {
  renderSettings();
  $("#settings-dialog").showModal();
}
$("#settings-btn").addEventListener("click", openSettings);

function renderSettings() {
  const cfg = syncCfg();
  const state = $("#backup-state");
  state.textContent = cfg
    ? (cfg.type === "drive" ? t("backup.drive") : t("backup.server")) + (lastSync ? " · " + new Date(lastSync).toLocaleTimeString(lang) : "")
    : t("backup.off");
  state.className = "small " + (cfg ? "ok" : "warn");
  $("#s-drive").hidden = !!cfg || !config.googleClientId;
  $("#s-cf").hidden = $("#s-join").hidden = !!cfg || !config.syncUrl;
  $("#s-now").hidden = $("#s-off").hidden = !cfg;
  $("#s-pair").hidden = cfg?.type !== "cloudflare";
  $("#s-lock").checked = lockMode();
  $("#s-locknow").hidden = !lockMode();
}

$("#s-lock").addEventListener("change", async (ev) => {
  const want = ev.target.checked;
  try {
    if (want) {
      const s = await ensureBackup();
      local = s; // the copy on this device now needs the password; forget the device key
      await saveLocal();
      await keyDel("device");
      await keyDel("backup");
      setStatus("#status", t("status.lockOn"));
    } else {
      local = await newDeviceKey();
      await keyPut("backup", backup).catch(() => {});
      await saveLocal();
      setStatus("#status", t("status.lockOff"));
    }
  } catch (e) {
    if (e?.code !== "JOIN_CANCELLED") setStatus("#status", errText(e), true);
  }
  renderSettings();
});
$("#s-locknow").addEventListener("click", lock);

$("#s-export").addEventListener("click", action(async () => {
  const s = await ensureBackup();
  const a = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(new Blob([await seal(s, vault)], { type: "application/json" })),
    download: `vault2fa-backup-${new Date().toISOString().slice(0, 10)}.json`,
  });
  a.click();
  URL.revokeObjectURL(a.href);
}));

$("#import-file").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  try {
    const text = await file.text();
    // a file made with this backup password opens directly; any other asks for its password
    let imported = backup && (await open(backup, text).catch(() => null));
    if (!imported) {
      const r = await askPassword("file", (pw) => unlockFile(text, pw));
      if (!r) return;
      imported = r.data;
      if (!backup) await setBackup(r.session); // a new device keeps using the password of its backup
    }
    await mutate((all) => Object.assign(all, merge({ tokens: all }, imported).tokens));
    $("#settings-dialog").close();
    setStatus("#status", t("status.imported"));
  } catch (e) {
    setStatus("#status", t("status.importFailed", { msg: errText(e) }), true);
  }
});

// ---------- password dialog (replaces prompt(): masked input, errors shown in place) ----------
// check(pw) does the work (derive, decrypt); the dialog stays open on a wrong password. Resolves null on cancel.
function askPassword(kind, check) {
  const d = $("#pw-dialog");
  const input = $("#pw-input");
  const titles = { new: "pw.newTitle", existing: "pw.existingTitle", file: "pw.existingTitle" };
  const texts = { new: "pw.newText", existing: "pw.existingText", file: "pw.fileText" };
  $("#pw-title").textContent = t(titles[kind]);
  $("#pw-text").textContent = t(texts[kind]);
  input.value = "";
  input.type = "password";
  input.autocomplete = kind === "new" ? "new-password" : "current-password";
  setStatus("#pw-status", "");
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      d.close();
      resolve(v);
    };
    $("#pw-form").onsubmit = async (ev) => {
      ev.preventDefault();
      $("#pw-ok").disabled = true;
      setStatus("#pw-status", t("status.busy"));
      try {
        finish(await check(input.value));
      } catch (e) {
        setStatus("#pw-status", errText(e), true);
        input.select();
      } finally {
        $("#pw-ok").disabled = false;
      }
    };
    $("#pw-cancel").onclick = () => finish(null);
    d.onclose = () => finish(null);
    d.showModal();
    input.focus();
  });
}
$("#pw-show").addEventListener("click", () => {
  const input = $("#pw-input");
  input.type = input.type === "password" ? "text" : "password";
  input.focus();
});

// ---------- helpers ----------
let screen = null; // "unlock" | "home", shown under the quick view when it closes
function show(id) {
  screen = id;
  const q = quickOn(); // works while locked too: it needs no saved data
  $("#settings-btn").hidden = id === "unlock";
  $("#unlock").hidden = q || id !== "unlock";
  $("#home").hidden = q || id !== "home";
  $("#quick").hidden = !q;
  $("#quick-save").hidden = !local;
}

function setStatus(sel, msg, isError = false) {
  const el = $(sel);
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

// a short bubble at the bottom: a status line near the top is easy to miss after scrolling
let toastTimer = 0;
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 2000);
}

async function copy(text, statusSel, okMsg) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(statusSel, "");
    toast(okMsg);
  } catch (e) {
    setStatus(statusSel, errText(e), true);
  }
}

$("#nudge-close").addEventListener("click", () => (localStorage.setItem(NUDGE_KEY, "1"), render()));
start()
  .then(() => {
    // nothing saved yet: open on "code without saving"; people with accounts land on their list
    if (screen === "home" && !accounts().length && !location.hash) history.replaceState(null, "", "#quick"), route();
  })
  .catch((e) => {
    show("home");
    setStatus("#status", errText(e), true);
  });
