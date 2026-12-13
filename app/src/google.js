// Google Drive sign-in on phones: the native Google Sign-In SDK, scope drive.appdata only (the app's hidden folder).
// Unlike the website, the phone keeps the Google sign-in, so background syncs get a fresh token silently.
// Needs a build of the app (not Expo Go) and OAuth clients for iOS (bundle ID) and Android (package + signing SHA-1).
import { Platform } from "react-native";
import { isRunningInExpoGo } from "expo";
import { OtpError } from "../core/index.js";
import config from "./config";
import { t } from "./i18n";

const DRIVE = "https://www.googleapis.com/auth/drive.appdata";
// iOS needs its own client ID; Android is matched by package name + signing key, with the web client ID alongside
const configured = Platform.OS === "ios" ? !!config.googleIosClientId : !!config.googleClientId;

let GS = null;
if (configured && !isRunningInExpoGo()) {
  try {
    GS = require("@react-native-google-signin/google-signin").GoogleSignin; // a native module: absent in Expo Go
    GS.configure({ scopes: [DRIVE], iosClientId: config.googleIosClientId || undefined, webClientId: config.googleClientId || undefined });
  } catch {
    GS = null;
  }
}
export const driveAvailable = !!GS;
export const forgetGoogle = () => {}; // the OS keeps the Google sign-in; no token is held here

const needsTap = () => Object.assign(new Error(t("sync.signin")), { needsTap: true });

// interactive = started by a tap, so the Google account picker may open
export async function googleToken(force = false, interactive = false) {
  if (!GS) throw new Error("Google Drive backup isn't available in this build of the app");
  const silent = await GS.signInSilently().catch(() => null);
  if (silent?.type !== "success") {
    if (!interactive) throw needsTap();
    if (Platform.OS === "android") await GS.hasPlayServices({ showPlayServicesUpdateDialog: true });
    if ((await GS.signIn()).type !== "success") throw new OtpError("JOIN_CANCELLED"); // closed the picker
  }
  if (!(GS.getCurrentUser()?.scopes || []).includes(DRIVE)) {
    // signed in before without Drive access (e.g. an older version): ask for it
    if (!interactive) throw needsTap();
    const r = await GS.addScopes({ scopes: [DRIVE] });
    if (r?.type !== "success") throw new OtpError("JOIN_CANCELLED");
  }
  let { accessToken } = await GS.getTokens(); // iOS refreshes an expired token here
  if (force && Platform.OS === "android") {
    // Drive said 401: drop Android's cached token and get a new one
    await GS.clearCachedAccessToken(accessToken);
    ({ accessToken } = await GS.getTokens());
  }
  return accessToken;
}
