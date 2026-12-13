// Vault2FA: one React Native app for iPhone, Android and the website (react-native-web).
// Screens: account list (home), "code without saving" (quick), plus sheets for add, scan, settings and passwords.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ActivityIndicator, Alert, AppState, BackHandler, FlatList, I18nManager, Image, Keyboard, KeyboardAvoidingView, Linking, Platform, Pressable, ScrollView, StyleSheet, Switch, Text, TextInput, View } from "react-native";
import { SafeAreaProvider, useSafeAreaInsets } from "react-native-safe-area-context";
import { StatusBar } from "expo-status-bar";
import Svg, { Circle, Path, Rect } from "react-native-svg";
import { CameraView, useCameraPermissions } from "expo-camera";
import * as Clipboard from "expo-clipboard";
import { base32Decode, totp, remaining, parseLines, quickCodes, formatResults, createVault, unlockFile, open, seal, merge, syncVault, rekeyVault, OtpError } from "./core/index.js";
import { t, errText, isRTL, lang, LANGS, setLang } from "./src/i18n";
import { loadVault, unlockVault, eraseVault, appLockSupported, turnOnAppLock, turnOffAppLock, bioAvailable, bioNeedsBuild, bioEnabled, enableBio, disableBio, refreshBio, unlockWithBio, saveVault, accounts, withTokens, withoutToken, parseInput, exportBackup, readBackup, requirePassword, dropPassword, keepBackupSession, readSetting, writeSetting } from "./src/vault";
import { providerFor, SYNC_KEY } from "./src/sync";
import { expo as appInfo } from "./app.json"; // the version a release is tagged with (vault2fa-vX.Y.Z)
import { driveAvailable, googleToken, forgetGoogle } from "./src/google";

I18nManager.allowRTL(isRTL);
const C = { bg: "#0f172a", card: "#1e293b", fg: "#f1f5f9", muted: "#94a3b8", accent: "#22c55e", danger: "#f87171", line: "#334155" };
const MONO = Platform.select({ ios: "Menlo", android: "monospace", default: "monospace" });
const group = (code) => (code.length === 6 ? code.slice(0, 3) + " " + code.slice(3) : code);
const LOGO = require("./assets/logo.png"); // the rounded app icon, transparent corners (not the splash image)
const WEB = Platform.OS === "web";
// offline app shell on the website (dist/sw.js, written by scripts/build.mjs); absent in `expo start`, where this just fails
if (WEB && !__DEV__ && "serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
const AUTO_LOCK_MS = 5 * 60_000; // "Require password": lock after 5 minutes away, as on the web
// "Require password" is on: the phones' keychain lock, or a vault sealed with the password (web)
const lockModeOf = (st) => !!st?.appLock || (!!st?.session && st.session.kdf.alg !== "DEVICE");
const ask = (msg) =>
  Platform.OS === "web"
    ? Promise.resolve(window.confirm(msg))
    : new Promise((res) => Alert.alert("Vault2FA", msg, [{ text: t("add.cancel"), style: "cancel", onPress: () => res(false) }, { text: t("pw.ok"), onPress: () => res(true) }]));
const labelOf = (tk, label) => tk.issuer || label || tk.account || "••••" + tk.secret.slice(-3);

// Insets applied as plain padding in JS. SafeAreaView pads natively on iOS, and under it the + button was
// drawn about one notch higher than where it took taps.
function SafeView({ bottom = true, style, children, ...rest }) {
  const i = useSafeAreaInsets();
  return (
    <View style={[style, { paddingTop: i.top, paddingLeft: i.left, paddingRight: i.right, paddingBottom: bottom ? i.bottom : 0 }]} {...rest}>
      {children}
    </View>
  );
}

function useNow() {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

// codes for a list of tokens, recomputed every second (totp is async)
function useCodes(tokens, now) {
  const [codes, setCodes] = useState({});
  const sec = Math.floor(now / 1000);
  useEffect(() => {
    let live = true;
    Promise.all(tokens.map(async (x) => [x.id, await totp(base32Decode(x.secret), x).catch(() => "")])).then((pairs) => live && setCodes(Object.fromEntries(pairs)));
    return () => {
      live = false;
    };
  }, [tokens, sec]);
  return codes;
}

async function copy(text, toast, msg) {
  try {
    await Clipboard.setStringAsync(text, { android: { isSensitive: true } });
    toast(msg);
  } catch {
    toast(t("app.copyFailed"), true);
  }
}

export default function App() {
  return (
    <SafeAreaProvider>
      <StatusBar style="light" />
      <Main />
    </SafeAreaProvider>
  );
}

function Main() {
  const [state, setStateRaw] = useState(null); // { session, vault, backup } | { locked: true }
  const [fatal, setFatal] = useState(null);
  const [screen, setScreenState] = useState(() => (WEB && location.hash === "#quick" ? "quick" : "home"));
  const [bio, setBio] = useState(false); // Face ID / fingerprint unlock is on
  const [, setLangTick] = useState(0); // re-render everything after a language change
  const [sheet, setSheetState] = useState(null); // "add" | "scan" | "settings"
  const [pw, setPw] = useState(null); // { kind, check, resolve }
  const [toast, setToastState] = useState(null);
  const [cfg, setCfgRaw] = useState(null); // backup target, as in SYNC_KEY
  const [chip, setChip] = useState({ state: "", msg: "" });
  const [lastSync, setLastSync] = useState(0);
  const toastTimer = useRef();
  // async flows (sync, connect, lock) read the latest values here, never a stale render's
  const cur = useRef(null);
  const cfgRef = useRef(null);
  const syncQueue = useRef(Promise.resolve());
  const now = useNow();

  const setState = (next) => {
    cur.current = next;
    setStateRaw(next);
  };
  const setCfg = (c) => {
    cfgRef.current = c;
    setCfgRaw(c);
  };
  // On the web the quick view has its own address, /#quick, so it can be bookmarked and the back button leaves it.
  function setScreen(name, replace = false) {
    if (WEB && name === "quick" && location.hash !== "#quick") replace ? history.replaceState(null, "", "#quick") : (location.hash = "quick");
    if (WEB && name !== "quick" && location.hash === "#quick") history.replaceState(null, "", location.pathname + location.search);
    setScreenState(name);
  }
  useEffect(() => {
    if (!WEB) return;
    const onHash = () => setScreenState(location.hash === "#quick" ? "quick" : "home");
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  async function chooseLang(l) {
    setLang(l);
    if (!WEB) await writeSetting("lang", l).catch(() => {});
    setSheet(null);
    setLangTick((n) => n + 1);
  }

  const showToast = useCallback((msg, error = false) => {
    setToastState({ msg, error });
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToastState(null), 2500);
  }, []);

  // after loading or unlocking: show the accounts, then sync quietly in the background
  async function enter(r) {
    setState(r);
    if (r.locked) return;
    setBio(await bioEnabled());
    const saved = JSON.parse((await readSetting(SYNC_KEY).catch(() => null)) || "null");
    setCfg(saved?.type === "drive" ? saved : null); // Google Drive only: an old own-server setting is ignored
    sync();
  }

  useEffect(() => {
    (WEB ? Promise.resolve(null) : readSetting("lang").catch(() => null))
      .then((l) => l && (setLang(l), setLangTick((n) => n + 1)))
      .then(loadVault)
      .then((r) => {
        enter(r);
        if (r.locked) return;
        if (!accounts(r.vault).length && !(WEB && location.hash)) setScreen("quick", true); // same default as the web app
        if (r.reset) showToast(t("status.reset"), true);
        else if (r.unsaved) showToast(t("status.noStorage"), true);
      })
      .catch((e) => setFatal(errText(e)));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // suspended apps run no timers, so compare timestamps on resume instead
  useEffect(() => {
    let awayAt = 0;
    const sub = AppState.addEventListener("change", (st) => {
      if (st !== "active") return void (awayAt = awayAt || Date.now());
      if (awayAt && Date.now() - awayAt > AUTO_LOCK_MS && lockModeOf(cur.current)) lock();
      awayAt = 0;
    });
    return () => sub.remove();
  }, []);

  const list = useMemo(() => (state?.vault ? accounts(state.vault) : []), [state]);

  async function update(nextVault) {
    await saveVault(cur.current.session, nextVault); // saved before it is shown, so what you see is on disk
    setState({ ...cur.current, vault: nextVault });
  }
  // for taps whose failure would otherwise vanish (save all, delete): say what went wrong
  const reportErrors = (fn) => (...a) => fn(...a).catch((e) => showToast(errText(e), true));
  async function add(tokens) {
    const [next, n] = withTokens(cur.current.vault, tokens);
    if (n) await update(next), sync();
    return n;
  }
  async function addOne(tk) {
    const n = await add([tk]);
    setSheet(null);
    setScreen("home");
    showToast(n ? t("status.added", { name: labelOf(tk) }) : t("quick.added", { n: 0 }));
  }

  function setSheet(name) {
    Keyboard.dismiss();
    setSheetState(name);
  }

  // resolves with check(password)'s result, or null when cancelled
  const askPassword = (kind, check) => new Promise((resolve) => setPw({ kind, check, resolve }));

  // ---------- backup password ----------
  // pw: the new backup password, when known; with the keychain lock it becomes the password that opens the app
  async function setBackup(b, pw) {
    const c = cur.current;
    if (c.appLock) {
      setState({ ...c, backup: b });
      await keepBackupSession(b);
      if (pw) await turnOnAppLock(pw);
    } else if (lockModeOf(c)) {
      // one password for everything when the app is locked: re-seal this device's copy with it
      await saveVault(b, c.vault);
      setState({ ...c, session: b, backup: b });
      await refreshBio(b, t("bio.prompt"));
    } else {
      setState({ ...c, backup: b });
      await keepBackupSession(b);
    }
  }
  // asked only when first needed (backup, export, app lock)
  async function ensureBackup() {
    if (cur.current.backup) return cur.current.backup;
    const r = await askPassword("new", async (p) => ({ b: await createVault(p), p }));
    if (!r) throw new OtpError("JOIN_CANCELLED");
    const b = r.b;
    await setBackup(b, r.p);
    return b;
  }

  // ---------- sync ----------
  function sync(target = cfgRef.current, interactive = false) {
    // one at a time; the result is merged into the *current* vault so edits made meanwhile are kept
    return (syncQueue.current = syncQueue.current.then(async () => {
      const started = cur.current;
      const provider = providerFor(target, interactive);
      if (!provider || !started?.backup) return false;
      setChip({ state: "syncing", msg: t("status.syncing") });
      try {
        const synced = await syncVault(provider, started.backup, started.vault);
        if (cur.current?.backup !== started.backup) return setChip({ state: "", msg: "" }), false; // locked or switched meanwhile: drop it (and stop the spinner)
        await update(merge(cur.current.vault, synced));
        const at = Date.now();
        setLastSync(at);
        const msg = t("status.synced", { time: new Date(at).toLocaleTimeString(lang) });
        setChip({ state: "ok", msg });
        if (interactive) showToast(msg); // syncs started by a tap say they finished; background ones stay quiet
        return true;
      } catch (e) {
        // background syncs can't open Google's popup: a quiet "tap to sync" state instead of an error
        if (e?.needsTap) return setChip({ state: "tap", msg: t("sync.signin") }), false;
        const msg = e?.code === "DECRYPT_FAILED" ? t("sync.otherVault") : t("status.syncFailed", { msg: errText(e) });
        setChip({ state: "error", msg });
        showToast(msg, true);
        return false;
      }
    }));
  }

  // Connect to a backup target. If it already holds a backup made elsewhere, ask for that backup's password
  // and combine it with this device (this is also how a new device restores).
  async function connectTarget(target) {
    const remote = await providerFor(target, true).pull();
    const b = cur.current.backup;
    const same = remote.file && b && (await open(b, remote.file).then(() => true, () => false));
    if (remote.file && !same) {
      const theirs = await askPassword("existing", async (p) => ({ ...(await unlockFile(remote.file, p)), p }));
      if (!theirs) throw new OtpError("JOIN_CANCELLED");
      await update(merge(theirs.data, cur.current.vault));
      await setBackup(theirs.session, theirs.p);
    } else await ensureBackup();
    // remember the target only once a first sync worked
    if (await sync(target, true)) {
      await writeSetting(SYNC_KEY, JSON.stringify(target));
      setCfg(target);
      setScreen("home");
    }
  }
  const action = (fn) => async () => {
    try {
      await fn();
    } catch (e) {
      if (e?.code !== "JOIN_CANCELLED") showToast(t("status.cfFailed", { msg: errText(e) }), true);
    }
  };
  const driveFlow = action(async () => {
    setSheet(null);
    await googleToken(false, true); // first thing inside the tap, so the browser allows Google's popup
    await connectTarget({ type: "drive" });
  });
  // re-checks the target: a new sign-in or another device's new password is handled here
  const syncNow = action(async () => {
    setSheet(null);
    const target = cfgRef.current;
    if (!target) return;
    if (target.type === "drive") await googleToken(false, true);
    await connectTarget(target);
  });
  async function backupOff() {
    if (!(await ask(t("confirm.backupOff")))) return;
    await writeSetting(SYNC_KEY, null);
    forgetGoogle();
    setCfg(null);
    setChip({ state: "", msg: "" });
    showToast(t("status.backupOff"));
  }

  // ---------- app lock ----------
  async function setLock(want) {
    try {
      const c = cur.current;
      if (want && appLockSupported) {
        // phones: the keychain lock, opened by the backup password (asked once here, so it is known to be right)
        let pw;
        if (!c.backup) {
          const r = await askPassword("new", async (p) => ({ b: await createVault(p), p }));
          if (!r) throw new OtpError("JOIN_CANCELLED");
          await setBackup(r.b);
          pw = r.p;
        } else {
          const probe = await seal(c.backup, { tokens: {} });
          pw = await askPassword("lock", async (p) => (await unlockFile(probe, p), p));
          if (!pw) throw new OtpError("JOIN_CANCELLED");
        }
        await turnOnAppLock(pw);
        setState({ ...cur.current, appLock: true });
        showToast(t("status.lockOn"));
      } else if (!want && c.appLock) {
        await turnOffAppLock();
        setState({ ...cur.current, appLock: false });
        await disableBio();
        setBio(false);
        showToast(t("status.lockOff"));
      } else if (want) {
        const b = await ensureBackup();
        await requirePassword(b, cur.current.vault);
        setState({ ...cur.current, session: b });
        showToast(t("status.lockOn"));
      } else {
        const session = await dropPassword(c.backup, c.vault);
        setState({ ...c, session });
        await disableBio();
        setBio(false);
        showToast(t("status.lockOff"));
      }
    } catch (e) {
      if (e?.code !== "JOIN_CANCELLED") showToast(errText(e), true);
    }
  }
  // Change the backup password, which is also the password that opens the app. The Drive copy is re-sealed first,
  // so a failure there changes nothing; other devices then ask for the new password once, on their next sync.
  const changePassword = action(async () => {
    setSheet(null);
    const c = cur.current;
    if (!c.backup) return;
    if (cfgRef.current?.type === "drive") await googleToken(false, true); // inside the tap: Google's popup is allowed
    const probe = await seal(c.backup, { tokens: {} });
    if (!(await askPassword("current", async (p) => (await unlockFile(probe, p), true)))) return;
    const r = await askPassword("new", async (p) => ({ b: await createVault(p), p }));
    if (!r) return;
    const provider = providerFor(cfgRef.current, true);
    if (provider) await update(await rekeyVault(provider, c.backup, r.b, cur.current.vault));
    await setBackup(r.b, r.p);
    showToast(t("pw.changed"));
  });
  async function setBioOn(want) {
    try {
      if (want) await enableBio(cur.current.session, t("bio.prompt"));
      else await disableBio();
      setBio(want);
      if (want) showToast(t("bio.on"));
    } catch (e) {
      showToast(errText(e), true); // e.g. the prompt was cancelled, or no face/fingerprint is enrolled
    }
  }
  function lock() {
    forgetGoogle();
    setSheet(null);
    setPw(null);
    setScreen("home");
    setState({ locked: true });
  }

  // ---------- backup files ----------
  const onExport = action(async () => {
    setSheet(null);
    await exportBackup(await ensureBackup(), cur.current.vault);
    showToast(t("app.exported"));
  });
  async function onImport() {
    setSheet(null);
    try {
      const text = await readBackup();
      if (!text) return;
      // a file made with this backup password opens directly; any other asks for its password
      const b = cur.current.backup;
      let imported = b && (await open(b, text).catch(() => null));
      if (!imported) {
        const r = await askPassword("file", async (p) => ({ ...(await unlockFile(text, p)), p }));
        if (!r) return;
        imported = r.data;
        if (!cur.current.backup) await setBackup(r.session, r.p); // a new device keeps using its backup's password
      }
      await update(merge(cur.current.vault, imported));
      sync();
      setScreen("home");
      showToast(t("status.imported"));
    } catch (e) {
      showToast(t("status.importFailed", { msg: errText(e) }), true);
    }
  }

  if (fatal) return <Centered><Text style={[s.text, { color: C.danger }]}>{fatal}</Text></Centered>;
  if (!state) return <Centered><ActivityIndicator color={C.accent} /></Centered>;
  if (state.locked) return <Unlock onOpen={enter} />;

  return (
    <SafeView style={s.root} bottom={false}>
      <View style={s.page}>
      <View style={s.topbar}>
        <View style={s.row}>
          <Image source={LOGO} style={{ width: 34, height: 34 }} accessibilityIgnoresInvertColors />
          <Text style={s.brand}>Vault2FA</Text>
        </View>
        <View style={s.row}>
          {!!cfg && <SyncChip chip={chip} onPress={syncNow} />}
          {screen === "home" && <IconButton icon="zap" a11y={t("app.quick")} onPress={() => setScreen("quick")} />}
          {screen === "home" && list.length > 0 && (
            <Pressable style={({ pressed }) => [s.addBtn, pressed && { opacity: 0.7 }]} hitSlop={8} onPress={() => setSheet("scan")}
              accessibilityRole="button" accessibilityLabel={t("add.scan")}>
              <Icon name="qr" size={22} color="#052e16" width={2.2} />
            </Pressable>
          )}
          <IconButton icon="settings" a11y={t("settings.title")} onPress={() => setSheet("settings")} />
        </View>
      </View>

      {screen === "quick" ? (
        <Quick now={now} onBack={() => setScreen("home")} toast={showToast} onLang={() => setSheet("lang")} onSave={reportErrors(async (tokens) => {
          const n = await add(tokens);
          setScreen("home");
          showToast(t("quick.added", { n }));
        })} />
      ) : (
        <Home list={list} now={now} toast={showToast} onAdd={setSheet} onLang={() => setSheet("lang")} onQuick={() => setScreen("quick")} onDelete={(x) => {
          const name = x.issuer || x.account;
          const del = reportErrors(async () => (await update(withoutToken(cur.current.vault, x.id)), sync()));
          if (Platform.OS === "web") return window.confirm(t("confirm.delete", { name })) && del();
          Alert.alert(t("token.delete"), t("confirm.delete", { name }), [{ text: t("add.cancel"), style: "cancel" }, { text: t("token.delete"), style: "destructive", onPress: del }]);
        }} />
      )}

      </View>
      {toast && <View style={[s.toast, toast.error && { backgroundColor: "#7f1d1d" }, { pointerEvents: "none" }]}><Text style={[s.text, s.center]}>{toast.msg}</Text></View>}

      {sheet === "add" && <AddSheet visible onClose={() => setSheet(null)} onScan={() => setSheet("scan")} onSave={addOne} />}
      {sheet === "scan" && <ScanSheet visible onClose={() => setSheet(null)} onToken={addOne} onKey={() => setSheet("add")} />}
      {sheet === "settings" && (
        <SettingsSheet onClose={() => setSheet(null)} cfg={cfg} lastSync={lastSync} locked={lockModeOf(state)}
          onDrive={driveFlow} onSyncNow={syncNow} onBackupOff={backupOff} onLang={() => setSheet("lang")}
          onLock={setLock} onLockNow={lock} onExport={onExport} onImport={onImport} bio={bio} onBio={setBioOn} hasBackup={!!state?.backup} onChangePw={changePassword} />
      )}
      {sheet === "lang" && <LangSheet onClose={() => setSheet(null)} onPick={chooseLang} />}
      <PasswordSheet req={pw} onDone={(v) => {
        pw.resolve(v);
        setPw(null);
      }} />
    </SafeView>
  );
}

function Unlock({ onOpen }) {
  const [forgot, setForgot] = useState(0); // 0 password, 1 explained, 2 asked to confirm the erase
  const [canBio, setCanBio] = useState(false);
  const bioFailed = useRef(false); // the stored key is gone or stale: store it again once the password works
  const [value, setValue] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const reportUnlockErrors = (fn) => () => fn().catch((e) => setErr(errText(e)));
  async function tryBio() {
    const r = await unlockWithBio(t("bio.prompt"));
    if (r) return onOpen(r);
    bioFailed.current = true; // cancelled counts too: harmless, it only re-saves the same key
  }
  useEffect(() => {
    bioEnabled().then((on) => on && (setCanBio(true), tryBio()));
  }, []);
  async function submit() {
    if (busy || !value) return;
    setBusy(true);
    setErr("");
    await new Promise((r) => setTimeout(r, 50)); // let the spinner paint before the slow key derivation
    try {
      const r = await unlockVault(value);
      if (bioFailed.current) await refreshBio(r.session, t("bio.prompt"));
      onOpen(r);
    } catch (e) {
      setErr(e?.code === "TOO_MANY" ? t("applock.wait", { s: e.wait }) : errText(e));
      setBusy(false);
    }
  }
  return (
    <SafeView style={s.root}>
      <ScrollView contentContainerStyle={s.empty} keyboardShouldPersistTaps="handled">
        <Image source={LOGO} style={s.bigLogo} />
        <Text style={s.h2}>{t("unlock.title")}</Text>
        <Text style={s.label}>{t("pw.label")}</Text>
        <TextInput style={s.input} value={value} onChangeText={setValue} secureTextEntry autoCapitalize="none" autoCorrect={false} editable={!busy} onSubmitEditing={submit} autoFocus />
        {busy && <View style={[s.row, { marginTop: 4 }]}><ActivityIndicator color={C.accent} /><Text style={[s.muted, { flex: 1 }]}>{t("status.busy")}</Text></View>}
        {!!err && <Text style={{ color: C.danger }}>{err}</Text>}
        <Button primary title={t("unlock.submit")} onPress={submit} disabled={busy} />
        {canBio && <Button title={t("bio.use")} onPress={tryBio} disabled={busy} />}
        {forgot === 0 ? (
          <Pressable onPress={() => setForgot(1)} accessibilityRole="button" style={{ padding: 10 }}><Text style={s.link}>{t("forgot.link")}</Text></Pressable>
        ) : (
          <View style={[s.card, { flexDirection: "column", alignItems: "stretch" }]}>
            <Text style={s.muted}>{t("forgot.text")}</Text>
            <Pressable onPress={reportUnlockErrors(async () => (forgot === 2 ? (forgetGoogle(), onOpen(await eraseVault())) : setForgot(2)))} accessibilityRole="button"
              style={({ pressed }) => [s.btn, s.btnSecondary, { borderColor: C.danger }, pressed && { opacity: 0.6 }]}>
              <Text style={[s.btnText, { color: C.danger }]}>{t(forgot === 2 ? "forgot.confirm" : "forgot.erase")}</Text>
            </Pressable>
            <Button title={t("forgot.keep")} onPress={() => setForgot(0)} />
          </View>
        )}
      </ScrollView>
    </SafeView>
  );
}

function Home({ list, now, toast, onAdd, onQuick, onDelete, onLang }) {
  const codes = useCodes(list, now);
  if (!list.length)
    return (
      <ScrollView contentContainerStyle={s.empty}>
        <Image source={LOGO} style={s.bigLogo} />
        <Text style={s.h2}>{t("empty.title")}</Text>
        <Text style={[s.muted, s.center]}>{t("empty.text")}</Text>
        <Button primary title={t("add.scan")} onPress={() => onAdd("scan")} />
        <Button title={t("empty.key")} onPress={() => onAdd("add")} />
        <Pressable style={s.quickCard} onPress={onQuick} accessibilityRole="button">
          <View style={s.quickIcon}><Icon name="zap" color={C.accent} /></View>
          <View style={{ flex: 1 }}>
            <Text style={[s.text, { color: C.accent, fontWeight: "700" }]}>{t("quick.cardTitle")}</Text>
            <Text style={s.muted}>{t("quick.cardText")}</Text>
          </View>
        </Pressable>
        <Footer onLang={onLang} />
      </ScrollView>
    );
  return (
    <View style={{ flex: 1 }}>
      <FlatList data={list} keyExtractor={(x) => x.id} contentContainerStyle={{ padding: 16, paddingBottom: 40 }}
        renderItem={({ item: x }) => (
          <TokenRow name={x.issuer || x.account} sub={x.issuer ? x.account : ""} code={codes[x.id]} left={remaining(x.period, now)} period={x.period}
            onPress={() => codes[x.id] && copy(codes[x.id], toast, t("status.copied"))} onDelete={() => onDelete(x)} />
        )}
        ListFooterComponent={<Footer onLang={onLang} />} />
    </View>
  );
}

// one account, laid out like the web app: avatar, name, code, countdown pie, delete
function TokenRow({ name, sub, code, left, period, onPress, onDelete }) {
  const low = left <= 5;
  // two sibling buttons (copy, delete): a button inside a button is invalid on the web
  return (
    <View style={s.card}>
      <Pressable style={s.cardMain} onPress={onPress} accessibilityRole="button" accessibilityHint={t("token.copy")}>
        <View style={s.avatar}><Text style={s.avatarText}>{(name[0] || "?").toUpperCase()}</Text></View>
        <View style={{ flex: 1 }}>
          <Text style={s.name} numberOfLines={1}>{name}</Text>
          {!!sub && <Text style={s.muted} numberOfLines={1}>{sub}</Text>}
        </View>
        <Text style={[s.code, low && { color: C.danger }]}>{code ? group(code) : "••• •••"}</Text>
        <Pie left={left} period={period} color={low ? C.danger : C.accent} />
      </Pressable>
      {onDelete && (
        <Pressable onPress={onDelete} hitSlop={8} style={{ padding: 4 }} accessibilityRole="button" accessibilityLabel={t("token.delete")}>
          <Icon name="x" size={20} color={C.muted} />
        </Pressable>
      )}
    </View>
  );
}

// seconds left as a filled wedge from 12 o'clock, clockwise (the web app's conic-gradient ring)
function Pie({ left, period, color, size = 36 }) {
  const r = size / 2;
  const f = Math.max(0, Math.min(1, left / period));
  const a = f * 2 * Math.PI;
  const x = r + r * Math.sin(a), y = r - r * Math.cos(a);
  const wedge = f >= 1 ? null : `M${r} ${r}L${r} 0A${r} ${r} 0 ${f > 0.5 ? 1 : 0} 1 ${x} ${y}Z`;
  return (
    <View style={{ width: size, height: size, alignItems: "center", justifyContent: "center", pointerEvents: "none" }}>
      <Svg width={size} height={size} style={StyleSheet.absoluteFill}>
        <Circle cx={r} cy={r} r={r} fill={C.line} />
        {f >= 1 ? <Circle cx={r} cy={r} r={r} fill={color} /> : f > 0 && <Path d={wedge} fill={color} />}
      </Svg>
      <Text style={{ color: C.fg, fontSize: 12, fontVariant: ["tabular-nums"] }}>{left}</Text>
    </View>
  );
}

function Quick({ now, onBack, onSave, toast, onLang }) {
  const [text, setText] = useState("");
  const [results, setResults] = useState([]);
  const entries = useMemo(() => parseLines(text), [text]);
  const sec = Math.floor(now / 1000);
  useEffect(() => {
    let live = true;
    quickCodes(entries).then((r) => live && setResults(r), () => {}); // half-typed input: keep the last results
    return () => {
      live = false;
    };
  }, [entries, sec]);
  const good = results.filter((r) => r.code);
  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding">
      <ScrollView contentContainerStyle={{ padding: 16, paddingBottom: 40 }} keyboardShouldPersistTaps="handled">
        <Pressable onPress={onBack} accessibilityRole="button" style={s.backLink}>
          <Icon name="back" size={18} color={C.accent} width={2.5} />
          <Text style={s.link}>{t("quick.back")}</Text>
        </Pressable>
        <Text style={s.h1}>{t("quick.title")}</Text>
        <Text style={s.label}>{t("quick.keys")}</Text>
        <TextInput style={[s.input, s.textarea]} multiline value={text} onChangeText={setText} placeholder={t("quick.placeholder")} placeholderTextColor="#64748b"
          autoCapitalize="none" autoCorrect={false} spellCheck={false} textAlignVertical="top" />
        <Text style={[s.muted, { marginTop: 6 }]}>{t("quick.hint")}</Text>
        {!entries.length && <Text style={[s.muted, s.center, { marginTop: 24 }]}>{t("quick.waiting")}</Text>}
        <View style={{ marginTop: 12 }}>
          {results.map((r, i) =>
            r.code ? (
              <TokenRow key={i} name={labelOf(r.token, r.label)} sub={r.token.issuer ? r.token.account : ""}
                code={r.code} left={r.remaining} period={r.token.period} onPress={() => copy(r.code, toast, t("status.copied"))} />
            ) : (
              <View key={i} style={s.card}><View style={{ flex: 1 }}><Text style={s.name} numberOfLines={1}>{r.line}</Text><Text style={{ color: C.danger }}>{errText(r.error)}</Text></View></View>
            ),
          )}
        </View>
        {good.length > 0 && (
          <View style={s.actions}>
            <Button grow primary title={t("quick.copyAll")} onPress={() => copy(formatResults(results), toast, t("quick.copiedAll", { n: good.length }))} />
            <Button grow title={t("quick.saveAll")} onPress={() => onSave(good.map((r) => ({ ...r.token, issuer: labelOf(r.token, r.label) })))} />
          </View>
        )}
        <Footer onLang={onLang} />
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

function AddSheet({ visible, onClose, onScan, onSave }) {
  const [key, setKey] = useState("");
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => {
    if (visible) setKey(""), setName(""), setErr("");
  }, [visible]);
  function onKey(v) {
    setKey(v);
    if (/^otpauth:/i.test(v.trim()) && !name) {
      try {
        setName(parseInput(v, "").issuer);
      } catch {}
    }
  }
  async function save() {
    try {
      await onSave(parseInput(key, name));
    } catch (e) {
      setErr(errText(e));
    }
  }
  return (
    <Sheet visible={visible} onClose={onClose} title={t("add.heading")}>
      <Button primary title={t("add.scan")} onPress={onScan} />
      <Text style={s.label}>{t("add.key")}</Text>
      <TextInput style={s.input} value={key} onChangeText={onKey} autoCapitalize="none" autoCorrect={false} spellCheck={false} placeholder="JBSW Y3DP EHPK 3PXP" placeholderTextColor="#64748b" />
      <Text style={s.label}>{t("add.name")}</Text>
      <TextInput style={s.input} value={name} onChangeText={setName} onSubmitEditing={save} />
      {!!err && <Text style={{ color: C.danger, marginTop: 8 }}>{err}</Text>}
      <View style={s.actions}>
        <Button grow title={t("add.cancel")} onPress={onClose} />
        <Button grow primary title={t("add.save")} onPress={save} />
      </View>
    </Sheet>
  );
}

function ScanSheet({ visible, onClose, onToken, onKey }) {
  const [perm, requestPerm] = useCameraPermissions();
  const [err, setErr] = useState("");
  const busy = useRef(false);
  useEffect(() => {
    if (visible) (busy.current = false), setErr("");
  }, [visible]);
  async function onScan({ data }) {
    if (busy.current) return;
    busy.current = true;
    try {
      await onToken(parseInput(data, ""));
    } catch (e) {
      setErr(errText(e));
      setTimeout(() => (busy.current = false), 1500); // let the user point at another code
    }
  }
  return (
    <Overlay visible={visible} onClose={onClose} style={{ backgroundColor: C.bg }}>
      <SafeView style={s.root}><View style={{ flex: 1, padding: 16 }}>
        <Text style={s.h1}>{t("add.scan")}</Text>
        {!perm ? null : !perm.granted ? (
          <View style={{ gap: 12 }}>
            <Text style={s.muted}>{t("app.cameraDenied")}</Text>
            <Button primary title={t("app.allowCamera")} onPress={requestPerm} />
          </View>
        ) : (
          visible && (
            <View style={s.camera}>
              <CameraView style={StyleSheet.absoluteFill} facing="back" barcodeScannerSettings={{ barcodeTypes: ["qr"] }} onBarcodeScanned={onScan} />
            </View>
          )
        )}
        <Text style={[s.muted, s.center, { marginTop: 12 }]}>{t("app.scanHint")}</Text>
        {!!err && <Text style={[s.center, { color: C.danger, marginTop: 8 }]}>{err}</Text>}
        <View style={{ flex: 1 }} />
        <View style={s.actions}>
          <Button grow title={t("app.close")} onPress={onClose} />
          <Button grow title={t("empty.key")} onPress={onKey} />
        </View>
      </View></SafeView>
    </Overlay>
  );
}

function SettingsSheet({ onClose, cfg, lastSync, locked, onDrive, onSyncNow, onBackupOff, onLang, onLock, onLockNow, onExport, onImport, bio, onBio, hasBackup, onChangePw }) {
  const state = cfg
    ? t("backup.drive") + (lastSync ? " · " + new Date(lastSync).toLocaleTimeString(lang) : "")
    : t("backup.off");
  return (
    <Sheet visible onClose={onClose} title={t("settings.title")}>
      <ScrollView style={{ maxHeight: 520 }} contentContainerStyle={{ gap: 8 }}>
        <Text style={s.section}>{t("backup.title")}</Text>
        <Text style={{ color: cfg ? C.accent : "#f59e0b", fontSize: 14 }}>{state}</Text>
        {!cfg && driveAvailable && <Button primary title={t("backup.enableDrive")} onPress={onDrive} />}
        {!!cfg && <Button title={t("backup.now")} onPress={onSyncNow} />}
        {!!cfg && <Button title={t("backup.turnOff")} onPress={onBackupOff} />}

        <Text style={[s.section, { marginTop: 12 }]}>{t("security.title")}</Text>
        <View style={[s.row, { justifyContent: "space-between" }]}>
          <Text style={[s.text, { flex: 1 }]}>{t("security.lock")}</Text>
          <Switch value={locked} onValueChange={onLock} trackColor={{ true: C.accent, false: C.line }} accessibilityLabel={t("security.lock")} />
        </View>
        <Text style={s.muted}>{t("security.lockHelp")}</Text>
        {locked && bioAvailable() && (
          <>
            <View style={[s.row, { justifyContent: "space-between" }]}>
              <Text style={[s.text, { flex: 1 }]}>{t("bio.label")}</Text>
              <Switch value={bio} onValueChange={onBio} trackColor={{ true: C.accent, false: C.line }} accessibilityLabel={t("bio.label")} />
            </View>
            <Text style={s.muted}>{t("bio.help")}</Text>
          </>
        )}
        {locked && bioNeedsBuild && <Text style={s.muted}>{t("bio.needsBuild")}</Text>}
        {locked && <Button title={t("menu.lock")} onPress={onLockNow} />}
        {hasBackup && <Button title={t("pw.change")} onPress={onChangePw} />}

        <Text style={[s.section, { marginTop: 12 }]}>{t("file.title")}</Text>
        <Button title={t("menu.export")} onPress={onExport} />
        <Button title={t("menu.import")} onPress={onImport} />

        <Text style={[s.section, { marginTop: 12 }]}>{t("lang.label")}</Text>
        <Button title={LANGS[lang]} onPress={onLang} />
      </ScrollView>
      <View style={s.actions}><Button grow primary title={t("settings.done")} onPress={onClose} /></View>
    </Sheet>
  );
}

function LangSheet({ onClose, onPick }) {
  return (
    <Sheet visible onClose={onClose} title={t("lang.label")}>
      <ScrollView style={{ maxHeight: 460 }}>
        {Object.entries(LANGS).map(([code, label]) => (
          <Pressable key={code} onPress={() => onPick(code)} accessibilityRole="button" style={({ pressed }) => [s.langRow, pressed && { opacity: 0.6 }]}>
            <Text style={[s.text, code === lang && { color: C.accent, fontWeight: "700" }]}>{label}</Text>
          </Pressable>
        ))}
      </ScrollView>
    </Sheet>
  );
}

// a link that is a real <a href> on the web (new tab for other sites) and opens the browser on phones
const SITE = WEB ? "" : "https://vault2fa.io.vn";
const REPO = "https://github.com/tannht/vault2fa";
function Link({ url, children }) {
  const external = /^https?:/.test(url);
  const props = WEB ? { href: url, hrefAttrs: external ? { target: "_blank", rel: "noopener" } : undefined } : { onPress: () => Linking.openURL(url) };
  return <Text style={s.footLink} {...props}>{children}</Text>;
}
// same footer as the old web app
// footer, three tiers: actions (language, source code), links (legal, sister sites), then version and credit
function Footer({ onLang }) {
  return (
    <View style={s.footer}>
      <View style={s.footActions}>
        <Pressable onPress={onLang} accessibilityRole="button" accessibilityLabel={t("lang.label")} style={s.langBtn}>
          <Text style={s.footBtnText}>{LANGS[lang]}</Text>
          <Icon name="down" size={16} color={C.muted} />
        </Pressable>
        <Pressable accessibilityRole="link" accessibilityLabel="GitHub" style={s.langBtn}
          {...(WEB ? { href: REPO, hrefAttrs: { target: "_blank", rel: "noopener" } } : { onPress: () => Linking.openURL(REPO) })}>
          <Svg width={16} height={16} viewBox="0 0 16 16" pointerEvents="none">
            <Path fill={C.fg} d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
          </Svg>
          <Text style={s.footBtnText}>GitHub</Text>
        </Pressable>
      </View>
      <Text style={s.footText}>
        <Link url={SITE + "/privacy.html"}>{t("footer.privacy")}</Link>{"  ·  "}<Link url={SITE + "/terms.html"}>{t("footer.terms")}</Link>
      </Text>
      <Text style={s.footText}>
        {t("footer.linked")}: <Link url="https://blinky.io.vn/">Blinky</Link>{"  ·  "}<Link url="https://aurion.io.vn/">Aurion</Link>
      </Text>
      <Text style={s.version}>
        v{appInfo.version}{"  ·  "}Powered by <Link url="https://metoolzy.com/">Metoolzy</Link>
      </Text>
    </View>
  );
}

// the cloud in the top bar: green when synced, red dot on errors, amber dot when Google needs a tap
// the sync button: Google Drive's logo, with a dot for the state (green synced, red failed, amber sign in again)
function SyncChip({ chip, onPress }) {
  const dot = chip.state === "ok" ? C.accent : chip.state === "error" ? C.danger : chip.state === "tap" ? "#f59e0b" : null;
  return (
    <Pressable onPress={onPress} accessibilityRole="button" accessibilityLabel={chip.msg || t("backup.now")} hitSlop={8}
      style={{ padding: 8, opacity: chip.state === "syncing" ? 0.45 : 1 }}>
      <DriveLogo />
      {dot && <View style={{ position: "absolute", top: 6, right: 6, width: 8, height: 8, borderRadius: 4, backgroundColor: dot, pointerEvents: "none" }} />}
    </Pressable>
  );
}

function PasswordSheet({ req, onDone }) {
  const [value, setValue] = useState("");
  const [show, setShow] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (req) setValue(""), setErr(""), setBusy(false), setShow(false);
  }, [req]);
  if (!req) return null;
  const title = req.kind === "new" ? t("pw.newTitle") : t("pw.existingTitle");
  const text = t({ new: "pw.newText", existing: "pw.existingText", file: "pw.fileText", lock: "applock.text", current: "pw.currentText" }[req.kind]);
  async function ok() {
    if (busy) return;
    if (req.kind === "new" && value.length < 10) return setErr(t("err.PASSWORD_TOO_SHORT"));
    setBusy(true);
    setErr("");
    await new Promise((r) => setTimeout(r, 50)); // let the spinner paint before the slow key derivation
    try {
      onDone(await req.check(value));
    } catch (e) {
      setErr(errText(e));
      setBusy(false);
    }
  }
  return (
    <Sheet visible onClose={() => !busy && onDone(null)} title={title}>
      <Text style={s.muted}>{text}</Text>
      <Text style={s.label}>{t("pw.label")}</Text>
      <View style={s.row}>
        <TextInput style={[s.input, { flex: 1 }]} value={value} onChangeText={setValue} secureTextEntry={!show} autoCapitalize="none" autoCorrect={false} editable={!busy} onSubmitEditing={ok} autoFocus />
        <Pressable onPress={() => setShow(!show)} style={{ padding: 10 }}><Text style={s.link}>{t("pw.show")}</Text></Pressable>
      </View>
      {busy && <View style={[s.row, { marginTop: 10 }]}><ActivityIndicator color={C.accent} /><Text style={[s.muted, { flex: 1 }]}>{t("app.slow")}</Text></View>}
      {!!err && <Text style={{ color: C.danger, marginTop: 8 }}>{err}</Text>}
      <View style={s.actions}>
        <Button grow title={t("add.cancel")} onPress={() => onDone(null)} disabled={busy} />
        <Button grow primary title={t("pw.ok")} onPress={ok} disabled={busy} />
      </View>
    </Sheet>
  );
}

// Drawn over the screen rather than a native Modal: iOS presents one Modal at a time and silently drops
// the next one (the + button did nothing after the first account was added).
function Overlay({ visible, onClose, style, children }) {
  useEffect(() => {
    if (!visible) return;
    const sub = BackHandler.addEventListener("hardwareBackPress", () => (onClose(), true));
    return () => sub.remove();
  }, [visible, onClose]);
  if (!visible) return null;
  return <View style={[StyleSheet.absoluteFill, { zIndex: 10, elevation: 10 }, style]}>{children}</View>;
}

function Sheet({ visible, onClose, title, children }) {
  return (
    <Overlay visible={visible} onClose={onClose}>
      <KeyboardAvoidingView style={s.backdrop} behavior="padding">
        <Pressable style={StyleSheet.absoluteFill} onPress={onClose} accessibilityLabel={t("app.close")} />
        <View style={s.sheet}>
          <Text style={s.h2}>{title}</Text>
          {children}
        </View>
      </KeyboardAvoidingView>
    </Overlay>
  );
}

function Button({ title, onPress, primary, disabled, grow }) {
  return (
    <Pressable onPress={onPress} disabled={disabled} accessibilityRole="button"
      style={({ pressed }) => [s.btn, grow && s.grow, primary ? s.btnPrimary : s.btnSecondary, (pressed || disabled) && { opacity: 0.6 }]}>
      <Text style={[s.btnText, primary && { color: "#052e16" }]}>{title}</Text>
    </Pressable>
  );
}
function IconButton({ icon, a11y, onPress }) {
  return (
    <Pressable onPress={onPress} accessibilityRole="button" accessibilityLabel={a11y} hitSlop={8} style={{ padding: 8 }}>
      <Icon name={icon} color={C.muted} />
    </Pressable>
  );
}
// same line icons as the web app (Feather style, 24x24, stroked)
const ICONS = {
  zap: <Path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z" />,
  plus: <Path d="M12 5v14M5 12h14" />,
  x: <Path d="M18 6 6 18M6 6l12 12" />,
  down: <Path d="M6 9l6 6 6-6" />,
  qr: (
    <>
      <Rect x="3" y="3" width="5" height="5" rx="1" />
      <Rect x="16" y="3" width="5" height="5" rx="1" />
      <Rect x="3" y="16" width="5" height="5" rx="1" />
      <Path d="M21 16h-3a2 2 0 0 0-2 2v3M21 21v.01M12 7v3a2 2 0 0 1-2 2H7M3 12h.01M12 3h.01M12 16v.01M16 12h1M21 12v.01M12 21v-1" />
    </>
  ),
  back: <Path d="M15 18l-6-6 6-6" />,
  settings: (
    <>
      <Circle cx="12" cy="12" r="3" />
      <Path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z" />
    </>
  ),
};
// Decoration only: on iOS an Svg takes the touch for itself, so a button whose middle is an icon (the + button) never got pressed.
function Icon({ name, size = 22, color = C.fg, width = 2 }) {
  return (
    <View style={{ pointerEvents: "none" }}>
      <Svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={width} strokeLinecap="round" strokeLinejoin="round"
        pointerEvents="none" style={name === "back" && isRTL ? { transform: [{ scaleX: -1 }] } : undefined}>
        {ICONS[name]}
      </Svg>
    </View>
  );
}
// Google Drive's product logo (its own colours), to say plainly where the backup goes
function DriveLogo({ size = 22 }) {
  return (
    <View style={{ pointerEvents: "none" }}>
      <Svg width={size} height={(size * 78) / 87.3} viewBox="0 0 87.3 78" pointerEvents="none">
        <Path d="m6.6 66.85 3.85 6.65c.8 1.4 1.95 2.5 3.3 3.3l13.75-23.8h-27.5c0 1.55.4 3.1 1.2 4.5z" fill="#0066da" />
        <Path d="m43.65 25-13.75-23.8c-1.35.8-2.5 1.9-3.3 3.3l-25.4 44a9.06 9.06 0 0 0 -1.2 4.5h27.5z" fill="#00ac47" />
        <Path d="m73.55 76.8c1.35-.8 2.5-1.9 3.3-3.3l1.6-2.75 7.65-13.25c.8-1.4 1.2-2.95 1.2-4.5h-27.502l5.852 11.5z" fill="#ea4335" />
        <Path d="m43.65 25 13.75-23.8c-1.35-.8-2.9-1.2-4.5-1.2h-18.5c-1.6 0-3.15.45-4.5 1.2z" fill="#00832d" />
        <Path d="m59.8 53h-32.3l-13.75 23.8c1.35.8 2.9 1.2 4.5 1.2h50.8c1.6 0 3.15-.45 4.5-1.2z" fill="#2684fc" />
        <Path d="m73.4 26.5-12.7-22c-.8-1.4-1.95-2.5-3.3-3.3l-13.75 23.8 16.15 28h27.45c0-1.55-.4-3.1-1.2-4.5z" fill="#ffba00" />
      </Svg>
    </View>
  );
}
const Centered = ({ children }) => <View style={[s.root, { alignItems: "center", justifyContent: "center", padding: 24 }]}>{children}</View>;

const s = StyleSheet.create({
  root: { flex: 1, backgroundColor: C.bg },
  topbar: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", paddingHorizontal: 16, paddingVertical: 8 },
  brand: { color: C.fg, fontSize: 22, fontWeight: "800" },
  version: { color: C.muted, fontSize: 12, textAlign: "center", opacity: 0.75 },
  row: { flexDirection: "row", alignItems: "center", gap: 8 },
  text: { color: C.fg, fontSize: 16 },
  muted: { color: C.muted, fontSize: 14, lineHeight: 20 },
  center: { textAlign: "center" },
  h1: { color: C.fg, fontSize: 26, fontWeight: "800", marginVertical: 12 },
  h2: { color: C.fg, fontSize: 21, fontWeight: "800", marginBottom: 10, textAlign: "center" },
  label: { color: C.muted, fontSize: 14, marginTop: 14, marginBottom: 6 },
  section: { color: C.muted, fontSize: 13, fontWeight: "700", letterSpacing: 1, textTransform: "uppercase", marginTop: 8 },
  link: { color: C.accent, fontSize: 16, fontWeight: "600", paddingVertical: 6 },
  backLink: { flexDirection: "row", alignItems: "center", gap: 4, alignSelf: "flex-start" },
  input: { backgroundColor: C.bg, color: C.fg, borderColor: C.line, borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
  textarea: { minHeight: 130, fontFamily: MONO, backgroundColor: C.card },
  empty: { padding: 24, paddingTop: 48, gap: 12, maxWidth: 560, width: "100%", alignSelf: "center" },
  quickCard: { flexDirection: "row", alignItems: "center", gap: 12, marginTop: 12, padding: 14, borderRadius: 14, borderWidth: 1, borderStyle: "dashed", borderColor: "#22c55e88", backgroundColor: "#22c55e1a" },
  quickIcon: { width: 40, height: 40, alignItems: "center", justifyContent: "center", borderRadius: 10, backgroundColor: "#22c55e38" },
  cardMain: { flex: 1, flexDirection: "row", alignItems: "center", gap: 12 },
  card: { flexDirection: "row", alignItems: "center", gap: 12, backgroundColor: C.card, borderRadius: 14, padding: 14, marginBottom: 10 },
  avatar: { width: 42, height: 42, borderRadius: 21, backgroundColor: "#14532d", alignItems: "center", justifyContent: "center" },
  avatarText: { color: C.fg, fontWeight: "800", fontSize: 17 },
  name: { color: C.fg, fontSize: 16, fontWeight: "700" },
  code: { color: C.accent, fontSize: 24, fontWeight: "700", fontVariant: ["tabular-nums"], fontFamily: MONO },
  page: { flex: 1, width: "100%", maxWidth: 640, alignSelf: "center" }, // one centered column on wide screens, like the web app
  footer: { alignItems: "center", gap: 12, marginTop: 32, paddingTop: 24, paddingBottom: 28, borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: C.line },
  footActions: { flexDirection: "row", justifyContent: "center", gap: 10, marginBottom: 4 },
  footBtnText: { color: C.fg, fontSize: 14 },
  footText: { color: C.muted, fontSize: 13, textAlign: "center", lineHeight: 20 },
  footLink: { color: "#cbd5e1", textDecorationLine: "underline", textDecorationColor: C.line },
  langBtn: { flexDirection: "row", alignItems: "center", gap: 8, borderWidth: 1, borderColor: C.line, backgroundColor: C.card, borderRadius: 10, paddingVertical: 7, paddingHorizontal: 12 },
  langRow: { paddingVertical: 12, paddingHorizontal: 4, borderBottomWidth: 1, borderBottomColor: C.line },
  bigLogo: { width: 76, height: 76, alignSelf: "center", marginBottom: 8 },
  addBtn: { width: 40, height: 40, borderRadius: 20, backgroundColor: C.accent, alignItems: "center", justifyContent: "center" },
  // a pill as wide as its text, centered (like the old web's), not a full-width bar
  toast: { position: "absolute", alignSelf: "center", bottom: 40, maxWidth: 560, marginHorizontal: 16, backgroundColor: "#14532d", paddingVertical: 10, paddingHorizontal: 18, borderRadius: 999 },
  actions: { flexDirection: "row", flexWrap: "wrap", gap: 10, marginTop: 16, justifyContent: "center" },
  grow: { flexGrow: 1, flexBasis: 140 }, // only inside a row of actions
  btn: { justifyContent: "center", paddingVertical: 14, paddingHorizontal: 16, borderRadius: 12, alignItems: "center" },
  btnPrimary: { backgroundColor: C.accent },
  btnSecondary: { backgroundColor: C.card, borderWidth: 1, borderColor: C.line },
  btnText: { color: C.fg, fontSize: 16, fontWeight: "700" },
  backdrop: { flex: 1, backgroundColor: "#000a", justifyContent: "flex-end" },
  sheet: { backgroundColor: C.card, borderTopLeftRadius: 20, borderTopRightRadius: 20, padding: 20, paddingBottom: 36, gap: 6, width: "100%", maxWidth: 640, alignSelf: "center" },
  camera: { aspectRatio: 1, width: "100%", borderRadius: 16, overflow: "hidden", backgroundColor: "#000" },
});
