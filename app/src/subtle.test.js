// The pure-JS subtle must give byte-identical results to real WebCrypto for everything core/ does.
import { expect, test } from "bun:test";
import { subtle as js } from "./subtle.js";

const native = globalThis.crypto.subtle;
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const same = (a, b) => expect(Buffer.from(a).toString("hex")).toBe(Buffer.from(b).toString("hex"));

test("HMAC matches for SHA-1/256/512", async () => {
  for (const hash of ["SHA-1", "SHA-256", "SHA-512"]) {
    const key = rnd(20), msg = rnd(8);
    const a = await js.sign("HMAC", await js.importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]), msg);
    const b = await native.sign("HMAC", await native.importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]), msg);
    same(a, b);
  }
});

test("PBKDF2 -> AES-GCM with AAD interoperates both ways, and tampering fails", async () => {
  const pw = new TextEncoder().encode("correct horse battery"), salt = rnd(16), iv = rnd(12);
  const aad = new TextEncoder().encode('{"alg":"PBKDF2-SHA256"}'), data = new TextEncoder().encode("hello vault");
  const p = { name: "PBKDF2", hash: "SHA-256", salt, iterations: 1000 };
  const kj = await js.deriveKey(p, await js.importKey("raw", pw, "PBKDF2", false, ["deriveKey"]), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const kn = await native.deriveKey(p, await native.importKey("raw", pw, "PBKDF2", false, ["deriveKey"]), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const g = { name: "AES-GCM", iv, additionalData: aad };
  const cj = await js.encrypt(g, kj, data);
  same(cj, await native.encrypt(g, kn, data));
  same(await native.decrypt(g, kn, cj), data);
  const bad = new Uint8Array(cj); bad[0] ^= 1;
  expect(js.decrypt(g, kj, bad)).rejects.toThrow();
  expect(js.decrypt({ ...g, additionalData: new Uint8Array(1) }, kj, cj)).rejects.toThrow();
});

test("core vault works on the pure-JS subtle", async () => {
  const real = globalThis.crypto;
  const fake = { subtle: js, getRandomValues: (a) => real.getRandomValues(a), randomUUID: () => real.randomUUID() };
  Object.defineProperty(globalThis, "crypto", { value: fake, configurable: true, writable: true });
  try {
    const { createVault, seal, unlockFile, emptyVault, totp, base32Decode } = await import("../core/index.js");
    const s = await createVault("correct horse battery", 100000);
    const file = await seal(s, { tokens: { a: { id: "a", issuer: "X", account: "", secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30, updatedAt: 1 } } });
    expect((await unlockFile(file, "correct horse battery")).data.tokens.a.issuer).toBe("X");
    expect(unlockFile(file, "wrong password!!")).rejects.toMatchObject({ code: "DECRYPT_FAILED" });
    expect(await totp(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), {}, 59000)).toBe("287082"); // RFC 6238
    expect(emptyVault().tokens).toEqual({});
    // biometric unlock: the password key's bytes, imported again, open the same file (no slow key derivation)
    const { rawKeyBytes } = await import("./subtle.js");
    const again = { key: await js.importKey("raw", rawKeyBytes(s.key), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]), kdf: s.kdf };
    const { open } = await import("../core/index.js");
    expect((await open(again, file)).tokens.a.issuer).toBe("X");
    expect(rawKeyBytes({})).toBe(null);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: real, configurable: true, writable: true });
  }
});
