// Reuses the web app's 11-language strings; only app-specific strings live here.
import { Platform } from "react-native";
import { getLocales } from "expo-localization";
import { DICTIONARIES, LANGS } from "../../web/i18n.js";

export { LANGS };

const APP = {
  en: {
    "app.scanHint": "Point the camera at the QR code",
    "app.cameraDenied": "Camera access is needed to scan QR codes.",
    "app.allowCamera": "Allow camera",
    "app.close": "Close",
    "app.quick": "Quick code",
    "app.slow": "Encrypting with your password, this can take up to a minute on a phone…",
    "app.exported": "Backup file ready",
    "app.copyFailed": "Could not copy",
  },
  vi: {
    "app.scanHint": "Hướng camera vào mã QR",
    "app.cameraDenied": "Cần quyền camera để quét mã QR.",
    "app.allowCamera": "Cho phép camera",
    "app.close": "Đóng",
    "app.quick": "Lấy mã nhanh",
    "app.slow": "Đang mã hoá bằng mật khẩu, trên điện thoại có thể mất tới một phút…",
    "app.exported": "Đã tạo file sao lưu",
    "app.copyFailed": "Không sao chép được",
  },
};

const web = Platform.OS === "web";
const pick = (l) => (l && DICTIONARIES[l.slice(0, 2).toLowerCase()] ? l.slice(0, 2).toLowerCase() : null);
// web: like the old site (?lang=, then the saved choice under the same "lang" key, else English, the language search engines see);
// phones: the device language
export let lang = (web ? pick(new URLSearchParams(location.search).get("lang")) || pick(localStorage.getItem("lang")) : pick(getLocales()[0]?.languageCode)) || "en";
export let isRTL = lang === "ar";
const applyDocument = () => web && ((document.documentElement.lang = lang), (document.documentElement.dir = isRTL ? "rtl" : "ltr"));
applyDocument();

// shortcut: on phones a switch to or from Arabic flips the layout direction only after the app restarts
export function setLang(l) {
  lang = DICTIONARIES[l] ? l : "en";
  isRTL = lang === "ar";
  applyDocument();
  if (web) localStorage.setItem("lang", lang);
}

export function t(key, vars = {}) {
  const s = APP[lang]?.[key] ?? APP.en[key] ?? DICTIONARIES[lang][key] ?? DICTIONARIES.en[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? "");
}
export const errText = (e) => (e?.code ? t("err." + e.code) : e?.message || String(e));
