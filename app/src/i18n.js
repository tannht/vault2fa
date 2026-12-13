// Reuses the web app's 11-language strings; only app-specific strings live here.
import { getLocales } from "expo-localization";
import { DICTIONARIES } from "../../web/i18n.js";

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

const code = (getLocales()[0]?.languageCode || "en").toLowerCase();
export const lang = DICTIONARIES[code] ? code : "en";
export const isRTL = lang === "ar";

export function t(key, vars = {}) {
  const s = APP[lang]?.[key] ?? APP.en[key] ?? DICTIONARIES[lang][key] ?? DICTIONARIES.en[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? "");
}
export const errText = (e) => (e?.code ? t("err." + e.code) : e?.message || String(e));
