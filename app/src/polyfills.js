// Runs before anything else (see index.js): gives Hermes the WebCrypto pieces web/core needs.
// Browsers (Expo web) already have them and are left untouched.
import { Platform } from "react-native";
import * as ExpoCrypto from "expo-crypto";
import { subtle } from "./subtle";

const c = globalThis.crypto || {};
if (!c.getRandomValues) c.getRandomValues = (a) => ExpoCrypto.getRandomValues(a);
if (!c.randomUUID) c.randomUUID = () => ExpoCrypto.randomUUID();
if (!c.subtle) c.subtle = subtle;
if (!globalThis.crypto) globalThis.crypto = c;

if (typeof globalThis.TextDecoder === "undefined") {
  // shortcut: UTF-8 only, enough for vault JSON; drop once Hermes ships TextDecoder everywhere
  globalThis.TextDecoder = class {
    decode(input) {
      const u = input instanceof Uint8Array ? input : new Uint8Array(input);
      let s = "";
      for (let i = 0; i < u.length; i += 4096) s += String.fromCharCode.apply(null, u.subarray(i, i + 4096));
      return decodeURIComponent(escape(s));
    }
  };
}

// React Native's own URL lacks searchParams, which parseOtpauth needs
if (Platform.OS !== "web") require("react-native-url-polyfill/auto");
