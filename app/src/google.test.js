// Phone Google sign-in: when it is silent, when it opens the account picker, when it asks for the Drive scope.
import { beforeEach, expect, mock, test } from "bun:test";

const DRIVE = "https://www.googleapis.com/auth/drive.appdata";
let gs;
const reset = () => {
  gs = {
    saved: false, // a previous sign-in the OS remembers
    scopes: [],
    picker: "success",
    cleared: [],
    configure() {},
    signInSilently: async () => (gs.saved ? { type: "success" } : { type: "noSavedCredentialFound" }),
    hasPlayServices: async () => true,
    signIn: async () => (gs.picker === "success" ? ((gs.saved = true), (gs.scopes = [DRIVE]), { type: "success" }) : { type: "cancelled" }),
    getCurrentUser: () => (gs.saved ? { scopes: gs.scopes } : null),
    addScopes: async ({ scopes }) => ((gs.scopes = [...gs.scopes, ...scopes]), { type: "success" }),
    getTokens: async () => ({ accessToken: "token" + gs.cleared.length }),
    clearCachedAccessToken: async (tk) => void gs.cleared.push(tk),
  };
};
reset();
mock.module("@react-native-google-signin/google-signin", () => ({ GoogleSignin: new Proxy({}, { get: (_, k) => gs[k] }) }));
mock.module("react-native", () => ({ Platform: { OS: "android" } }));
mock.module("expo", () => ({ isRunningInExpoGo: () => false }));
mock.module("./config", () => ({ default: { googleClientId: "web.apps.googleusercontent.com", googleIosClientId: "" } }));
mock.module("./i18n", () => ({ t: (k) => k }));
beforeEach(reset);

test("phone Google sign-in", async () => {
  const { googleToken, driveAvailable } = await import("./google.js");
  expect(driveAvailable).toBe(true);
  // never signed in: background syncs don't open anything, a tap does
  expect(googleToken(false, false)).rejects.toMatchObject({ needsTap: true });
  expect(await googleToken(false, true)).toBe("token0");
  // signed in: silent from now on, even in the background
  expect(await googleToken(false, false)).toBe("token0");
  // Drive said 401: a new token
  expect(await googleToken(true, false)).toBe("token1");
});

test("closing the account picker cancels quietly; a missing Drive scope is asked for", async () => {
  const { googleToken } = await import("./google.js");
  gs.picker = "cancelled";
  expect(googleToken(false, true)).rejects.toMatchObject({ code: "JOIN_CANCELLED" });
  gs.saved = true; // signed in before, without Drive access
  gs.scopes = ["email"];
  expect(googleToken(false, false)).rejects.toMatchObject({ needsTap: true });
  expect(await googleToken(false, true)).toBe("token0");
  expect(gs.scopes).toContain(DRIVE);
});
