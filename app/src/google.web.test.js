// Web Google token: survives a reload until it expires; a 401 or disconnecting drops it.
import { expect, mock, test } from "bun:test";

const store = {};
globalThis.localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => (store[k] = v), removeItem: (k) => delete store[k] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
mock.module("./config", () => ({ default: { googleClientId: "" } })); // no GIS script load in the test
mock.module("./i18n", () => ({ t: (k) => k }));

test("a saved token is reused after a reload, until it expires", async () => {
  store["vault2fa:gtoken"] = JSON.stringify({ value: "tok", exp: Date.now() + 60000 });
  const { googleToken, forgetGoogle } = await import("./google.web.js?reload1");
  expect(await googleToken(false, false)).toBe("tok"); // background sync after reload: no tap needed
  await expect(googleToken(true, false)).rejects.toMatchObject({ needsTap: true }); // 401: dropped
  expect(store["vault2fa:gtoken"]).toBeUndefined();
  store["vault2fa:gtoken"] = JSON.stringify({ value: "old", exp: Date.now() - 1 });
  const again = await import("./google.web.js?reload2");
  await expect(again.googleToken(false, false)).rejects.toMatchObject({ needsTap: true }); // expired
  forgetGoogle();
});
