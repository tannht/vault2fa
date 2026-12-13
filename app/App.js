// Vault2FA for phones: the same model as the web app (web/app.js), as one small React Native app.
// Screens: account list (home), "code without saving" (quick), plus sheets for add, scan, settings and passwords.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ActivityIndicator, Alert, BackHandler, FlatList, I18nManager, Keyboard, KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { SafeAreaProvider, useSafeAreaInsets } from "react-native-safe-area-context";
import { StatusBar } from "expo-status-bar";
import Svg, { Circle, Path } from "react-native-svg";
import { CameraView, useCameraPermissions } from "expo-camera";
import * as Clipboard from "expo-clipboard";
import { base32Decode, totp, remaining, parseLines, quickCodes, formatResults } from "../web/core/index.js";
import { t, errText, isRTL } from "./src/i18n";
import { loadVault, unlockVault, saveVault, accounts, withTokens, withoutToken, parseInput, exportBackup, readBackup, importBackup } from "./src/vault";

I18nManager.allowRTL(isRTL);
const C = { bg: "#0f172a", card: "#1e293b", fg: "#f1f5f9", muted: "#94a3b8", accent: "#22c55e", danger: "#f87171", line: "#334155" };
const MONO = Platform.select({ ios: "Menlo", android: "monospace", default: "monospace" });
const group = (code) => (code.length === 6 ? code.slice(0, 3) + " " + code.slice(3) : code);
// TEMP debug for the iOS + button: shows in the terminal running `npx expo start`. Remove once fixed.
const dbg = (...a) => __DEV__ && console.log("[v2fa]", ...a);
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
  const [state, setState] = useState(null); // { session, vault, backup } | { locked: true }
  const [fatal, setFatal] = useState(null);
  const [screen, setScreen] = useState("home");
  const [sheet, setSheetState] = useState(null); // "add" | "scan" | "settings"
  const [pw, setPw] = useState(null); // { kind, check, resolve }
  const [toast, setToastState] = useState(null);
  const toastTimer = useRef();
  const now = useNow();

  const showToast = useCallback((msg, error = false) => {
    setToastState({ msg, error });
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToastState(null), 2500);
  }, []);

  useEffect(() => {
    loadVault()
      .then((r) => {
        setState(r);
        if (r.locked) return;
        if (!accounts(r.vault).length) setScreen("quick"); // same default as the web app
        if (r.reset) showToast(t("status.reset"), true);
        else if (r.unsaved) showToast(t("status.noStorage"), true);
      })
      .catch((e) => setFatal(errText(e)));
  }, [showToast]);

  const list = useMemo(() => (state?.vault ? accounts(state.vault) : []), [state]);

  async function update(nextVault) {
    await saveVault(state.session, nextVault); // saved before it is shown, so what you see is on disk
    setState((s) => ({ ...s, vault: nextVault }));
  }
  // for taps whose failure would otherwise vanish (save all, delete): say what went wrong
  const reportErrors = (fn) => (...a) => fn(...a).catch((e) => showToast(errText(e), true));
  async function add(tokens) {
    const [next, n] = withTokens(state.vault, tokens);
    if (n) await update(next);
    return n;
  }
  async function addOne(tk) {
    const n = await add([tk]);
    await setSheet(null);
    setScreen("home");
    showToast(n ? t("status.added", { name: labelOf(tk) }) : t("quick.added", { n: 0 }));
  }

  function setSheet(name) {
    dbg("setSheet", name);
    Keyboard.dismiss();
    setSheetState(name);
  }

  // resolves with check(password)'s result, or null when cancelled
  const askPassword = (kind, check) => new Promise((resolve) => setPw({ kind, check, resolve }));

  if (fatal) return <Centered><Text style={[s.text, { color: C.danger }]}>{fatal}</Text></Centered>;
  if (!state) return <Centered><ActivityIndicator color={C.accent} /></Centered>;
  if (state.locked) return <Unlock onOpen={setState} />;

  return (
    <SafeView style={s.root} bottom={false}
      onTouchStart={(e) => dbg("touch at", Math.round(e.nativeEvent.pageX), Math.round(e.nativeEvent.pageY), "screen", screen, "sheet", sheet)}>
      <View style={s.topbar}>
        <Text style={s.brand}>Vault2FA</Text>
        <View style={s.row}>
          {screen === "home" && <IconButton icon="zap" a11y={t("app.quick")} onPress={() => setScreen("quick")} />}
          <IconButton icon="settings" a11y={t("settings.title")} onPress={() => setSheet("settings")} />
        </View>
      </View>

      {screen === "quick" ? (
        <Quick now={now} onBack={() => setScreen("home")} toast={showToast} onSave={reportErrors(async (tokens) => {
          const n = await add(tokens);
          setScreen("home");
          showToast(t("quick.added", { n }));
        })} />
      ) : (
        <Home list={list} now={now} toast={showToast} onAdd={setSheet} onQuick={() => setScreen("quick")} onDelete={(x) => {
          const name = x.issuer || x.account;
          const del = reportErrors(() => update(withoutToken(state.vault, x.id)));
          if (Platform.OS === "web") return window.confirm(t("confirm.delete", { name })) && del();
          Alert.alert(t("token.delete"), t("confirm.delete", { name }), [{ text: t("add.cancel"), style: "cancel" }, { text: t("token.delete"), style: "destructive", onPress: del }]);
        }} />
      )}

      {toast && <View style={[s.toast, toast.error && { backgroundColor: "#7f1d1d" }, { pointerEvents: "none" }]}><Text style={[s.text, s.center]}>{toast.msg}</Text></View>}

      {sheet === "add" && <AddSheet visible onClose={() => setSheet(null)} onScan={() => setSheet("scan")} onSave={addOne} />}
      {sheet === "scan" && <ScanSheet visible onClose={() => setSheet(null)} onToken={addOne} />}
      {sheet === "settings" && <SettingsSheet visible onClose={() => setSheet(null)}
        onExport={async () => {
          await setSheet(null);
          const ok = await askPassword("new", (p) => exportBackup(state.vault, p).then(() => true));
          if (ok) showToast(t("app.exported"));
        }}
        onImport={async () => {
          await setSheet(null);
          try {
            const text = await readBackup();
            if (!text) return;
            const merged = await askPassword("file", (p) => importBackup(state.vault, text, p));
            if (!merged) return;
            await update(merged);
            setScreen("home");
            showToast(t("status.imported"));
          } catch (e) {
            showToast(t("status.importFailed", { msg: errText(e) }), true);
          }
        }} />}
      <PasswordSheet req={pw} onDone={(v) => {
        pw.resolve(v);
        setPw(null);
      }} />
    </SafeView>
  );
}

function Unlock({ onOpen }) {
  const [value, setValue] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit() {
    if (busy || !value) return;
    setBusy(true);
    setErr("");
    await new Promise((r) => setTimeout(r, 50)); // let the spinner paint before the slow key derivation
    try {
      onOpen(await unlockVault(value));
    } catch (e) {
      setErr(errText(e));
      setBusy(false);
    }
  }
  return (
    <SafeView style={s.root}>
      <ScrollView contentContainerStyle={s.empty} keyboardShouldPersistTaps="handled">
        <Text style={s.h2}>{t("unlock.title")}</Text>
        <Text style={s.label}>{t("pw.label")}</Text>
        <TextInput style={s.input} value={value} onChangeText={setValue} secureTextEntry autoCapitalize="none" autoCorrect={false} editable={!busy} onSubmitEditing={submit} autoFocus />
        {busy && <View style={[s.row, { marginTop: 4 }]}><ActivityIndicator color={C.accent} /><Text style={[s.muted, { flex: 1 }]}>{t("status.busy")}</Text></View>}
        {!!err && <Text style={{ color: C.danger }}>{err}</Text>}
        <Button primary title={t("unlock.submit")} onPress={submit} disabled={busy} />
      </ScrollView>
    </SafeView>
  );
}

function Home({ list, now, toast, onAdd, onQuick, onDelete }) {
  const codes = useCodes(list, now);
  const insets = useSafeAreaInsets();
  if (!list.length)
    return (
      <ScrollView contentContainerStyle={s.empty}>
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
      </ScrollView>
    );
  return (
    <View style={{ flex: 1 }}>
      <FlatList data={list} keyExtractor={(x) => x.id} contentContainerStyle={{ padding: 16, paddingBottom: 110 }}
        renderItem={({ item: x }) => (
          <TokenRow name={x.issuer || x.account} sub={x.issuer ? x.account : ""} code={codes[x.id]} left={remaining(x.period, now)} period={x.period}
            onPress={() => codes[x.id] && copy(codes[x.id], toast, t("status.copied"))} onLongPress={() => onDelete(x)} />
        )} />
      <Pressable style={[s.fab, { bottom: 16 + insets.bottom }]} hitSlop={16} onPress={() => (dbg("+ onPress"), onAdd("add"))} accessibilityRole="button" accessibilityLabel={t("add.heading")}
        onPressIn={() => dbg("+ pressIn")} onPressOut={() => dbg("+ pressOut")}
        onLayout={(e) => {
          const { x, y, width, height } = e.nativeEvent.layout;
          dbg("+ button layout", Math.round(x), Math.round(y), Math.round(width), Math.round(height));
          e.currentTarget?.measureInWindow?.((wx, wy, w, h) => dbg("+ button in window", Math.round(wx), Math.round(wy), Math.round(w), Math.round(h)));
        }}>
        <Icon name="plus" size={30} color="#052e16" width={2.5} />
      </Pressable>
    </View>
  );
}

function TokenRow({ name, sub, code, left, period, onPress, onLongPress }) {
  const low = left <= 5;
  return (
    <Pressable style={s.card} onPress={onPress} onLongPress={onLongPress} accessibilityRole="button" accessibilityHint={t("token.copy")}>
      <View style={s.avatar}><Text style={s.avatarText}>{(name[0] || "?").toUpperCase()}</Text></View>
      <View style={{ flex: 1 }}>
        <Text style={s.name} numberOfLines={1}>{name}</Text>
        {!!sub && <Text style={s.muted} numberOfLines={1}>{sub}</Text>}
        <View style={s.bar}><View style={[s.barFill, { width: `${(left / period) * 100}%`, backgroundColor: low ? C.danger : C.accent }]} /></View>
      </View>
      <Text style={[s.code, low && { color: C.danger }]}>{code ? group(code) : "••• •••"}</Text>
    </Pressable>
  );
}

function Quick({ now, onBack, onSave, toast }) {
  const [text, setText] = useState("");
  const [results, setResults] = useState([]);
  const entries = useMemo(() => parseLines(text), [text]);
  const sec = Math.floor(now / 1000);
  useEffect(() => {
    let live = true;
    quickCodes(entries).then((r) => live && setResults(r));
    return () => {
      live = false;
    };
  }, [entries, sec]);
  const good = results.filter((r) => r.code);
  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === "ios" ? "padding" : undefined}>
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

function ScanSheet({ visible, onClose, onToken }) {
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
        <Button title={t("app.close")} onPress={onClose} />
      </View></SafeView>
    </Overlay>
  );
}

function SettingsSheet({ visible, onClose, onExport, onImport }) {
  return (
    <Sheet visible={visible} onClose={onClose} title={t("settings.title")}>
      <Text style={s.section}>{t("file.title")}</Text>
      <Button title={t("menu.export")} onPress={onExport} />
      <Button title={t("menu.import")} onPress={onImport} />
      <Text style={[s.muted, { marginTop: 16 }]}>{t("backup.off")}</Text>
      <View style={s.actions}><Button grow primary title={t("settings.done")} onPress={onClose} /></View>
    </Sheet>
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
  const text = req.kind === "new" ? t("pw.newText") : t("pw.fileText");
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
  dbg("Overlay render, visible:", visible);
  if (!visible) return null;
  return <View style={[StyleSheet.absoluteFill, { zIndex: 10, elevation: 10 }, style]}>{children}</View>;
}

function Sheet({ visible, onClose, title, children }) {
  return (
    <Overlay visible={visible} onClose={onClose}>
      <KeyboardAvoidingView style={s.backdrop} behavior={Platform.OS === "ios" ? "padding" : undefined}>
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
const Centered = ({ children }) => <View style={[s.root, { alignItems: "center", justifyContent: "center", padding: 24 }]}>{children}</View>;

const s = StyleSheet.create({
  root: { flex: 1, backgroundColor: C.bg },
  topbar: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", paddingHorizontal: 16, paddingVertical: 8 },
  brand: { color: C.fg, fontSize: 22, fontWeight: "800" },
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
  card: { flexDirection: "row", alignItems: "center", gap: 12, backgroundColor: C.card, borderRadius: 14, padding: 14, marginBottom: 10 },
  avatar: { width: 42, height: 42, borderRadius: 21, backgroundColor: "#14532d", alignItems: "center", justifyContent: "center" },
  avatarText: { color: C.fg, fontWeight: "800", fontSize: 17 },
  name: { color: C.fg, fontSize: 16, fontWeight: "700" },
  code: { color: C.accent, fontSize: 26, fontWeight: "700", fontVariant: ["tabular-nums"], fontFamily: MONO },
  bar: { height: 3, borderRadius: 2, backgroundColor: C.line, marginTop: 8, overflow: "hidden" },
  barFill: { height: 3 },
  fab: { position: "absolute", zIndex: 5, right: 20, bottom: 32, width: 62, height: 62, borderRadius: 31, backgroundColor: C.accent, alignItems: "center", justifyContent: "center", elevation: 6, shadowColor: "#000", shadowOpacity: 0.3, shadowRadius: 8, shadowOffset: { width: 0, height: 4 } },
  toast: { position: "absolute", left: 16, right: 16, bottom: 110, backgroundColor: "#14532d", padding: 14, borderRadius: 12 },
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
