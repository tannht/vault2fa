// Google Drive sign-in on the web: Google Identity Services token flow, scope drive.appdata only (same as the old web app).
import config from "./config";
import { t } from "./i18n";

export const driveAvailable = !!config.googleClientId;

// The access token is kept until it expires (~1h) so a reload or a new tab doesn't ask again. It only opens this
// app's hidden Drive folder, which holds the encrypted vault. Disconnecting Drive deletes it.
const KEY = "vault2fa:gtoken";
let gToken = (() => {
  try {
    const v = JSON.parse(localStorage.getItem(KEY));
    return v?.exp > Date.now() ? v : null;
  } catch {
    return null;
  }
})();
const keep = (v) => {
  gToken = v;
  try {
    v ? localStorage.setItem(KEY, JSON.stringify(v)) : localStorage.removeItem(KEY);
  } catch {}
};
const loadGis = () =>
  window.google?.accounts?.oauth2
    ? Promise.resolve()
    : new Promise((res, rej) =>
        document.head.append(Object.assign(document.createElement("script"), { src: "https://accounts.google.com/gsi/client", onload: res, onerror: () => rej(new Error(t("status.googleLoad"))) })),
      );
if (driveAvailable) loadGis().catch(() => {}); // preload so the sign-in popup opens within the user's tap

export const forgetGoogle = () => keep(null);

// Once the token expires, getting a new one opens a Google popup, which browsers allow only
// right after a tap, so background syncs never prompt: they fail with needsTap and the cloud button asks for a tap.
export async function googleToken(force = false, interactive = false) {
  if (!force && gToken && gToken.exp > Date.now()) return gToken.value;
  if (force) keep(null); // Drive said 401: this token is no good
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
    window.google.accounts.oauth2
      .initTokenClient({
        client_id: config.googleClientId,
        scope: "https://www.googleapis.com/auth/drive.appdata",
        callback: (r) => {
          if (r.error) return reject(new Error(r.error_description || r.error));
          keep({ value: r.access_token, exp: Date.now() + (r.expires_in - 60) * 1000 });
          resolve(r.access_token);
        },
        error_callback: (e) => reject(new Error("Google: " + (e.message || e.type))),
      })
      .requestAccessToken({ prompt: "" });
  });
}
