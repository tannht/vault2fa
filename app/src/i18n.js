// The 11-language strings are in strings.js; strings only the app uses live here.
import { Platform } from "react-native";
import { getLocales } from "expo-localization";
import { DICTIONARIES, LANGS } from "./strings.js";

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
    "app.noDrive": "Google Drive backup isn't in the phone app yet (it is on vault2fa.io.vn). For now, export an encrypted backup file below.",
    "forgot.link": "Forgot password?",
    "forgot.text": "Your password can't be recovered or reset: your codes are encrypted with it and nobody else ever has it, not even us. If it really is gone, you can erase the accounts on this device and start again. You will have to turn on 2FA again on each website, using its recovery codes or support.",
    "forgot.erase": "Erase this device and start over",
    "forgot.confirm": "Tap again to erase everything on this device",
    "forgot.keep": "Try again",
    "bio.label": "Unlock with Face ID or fingerprint",
    "bio.help": "Your password still opens the app, and is asked again if the faces or fingerprints on this device change.",
    "bio.use": "Use Face ID or fingerprint",
    "bio.prompt": "Unlock Vault2FA",
    "bio.on": "Face ID or fingerprint now unlocks the app",
    "bio.needsBuild": "Face ID unlock works in the installed app, not in Expo Go.",
    "applock.text": "Enter your current backup password: it is also the password that opens the app.",
    "applock.wait": "Too many wrong passwords. Try again in {s} s.",
    "pw.change": "Change password",
    "pw.currentText": "Enter your current password. The new one will encrypt your backups and open the app.",
    "pw.changed": "Password changed. Your other devices will ask for the new one once.",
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
    "app.noDrive": "Bản app điện thoại chưa có sao lưu Google Drive (đã có trên vault2fa.io.vn). Trước mắt, hãy xuất file sao lưu mã hoá ở bên dưới.",
    "forgot.link": "Quên mật khẩu?",
    "forgot.text": "Mật khẩu không thể khôi phục hay đặt lại: các mã của bạn được mã hoá bằng nó và không ai khác giữ nó, kể cả chúng tôi. Nếu thật sự đã quên, bạn có thể xoá các tài khoản trên máy này và bắt đầu lại. Khi đó bạn phải bật lại 2FA trên từng trang web, bằng mã khôi phục hoặc nhờ bộ phận hỗ trợ của trang đó.",
    "forgot.erase": "Xoá dữ liệu trên máy này và bắt đầu lại",
    "forgot.confirm": "Chạm lần nữa để xoá hết dữ liệu trên máy này",
    "forgot.keep": "Thử lại mật khẩu",
    "bio.label": "Mở khoá bằng Face ID hoặc vân tay",
    "bio.help": "Mật khẩu vẫn mở được app, và sẽ được hỏi lại nếu khuôn mặt hoặc vân tay trên máy này thay đổi.",
    "bio.use": "Dùng Face ID hoặc vân tay",
    "bio.prompt": "Mở khoá Vault2FA",
    "bio.on": "Đã bật mở khoá bằng Face ID hoặc vân tay",
    "bio.needsBuild": "Mở khoá bằng Face ID chỉ có trên bản app cài đặt, không có trong Expo Go.",
    "applock.text": "Nhập mật khẩu sao lưu hiện tại: đây cũng là mật khẩu để mở app.",
    "applock.wait": "Nhập sai quá nhiều lần. Thử lại sau {s} giây.",
    "pw.change": "Đổi mật khẩu",
    "pw.currentText": "Nhập mật khẩu hiện tại. Mật khẩu mới sẽ dùng để mã hoá bản sao lưu và mở app.",
    "pw.changed": "Đã đổi mật khẩu. Các thiết bị khác sẽ hỏi mật khẩu mới một lần.",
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
