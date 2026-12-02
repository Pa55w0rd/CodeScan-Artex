import assert from "node:assert/strict";
import test from "node:test";
import {
  AUTH_COOKIE_NAME,
  LEGACY_AUTH_COOKIE_NAME,
  TOKEN_STORAGE_KEY,
  clearAuthToken,
  readAuthToken,
  storeAuthToken,
} from "./auth-token.ts";

function browserFixture(t) {
  const saved = Object.fromEntries(
    ["window", "document", "localStorage"].map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]),
  );
  const storage = new Map([[TOKEN_STORAGE_KEY, "local-token"]]);
  const cookies = new Map([[LEGACY_AUTH_COOKIE_NAME, "other-port-token"]]);
  const writes = [];
  const document = {};
  Object.defineProperty(document, "cookie", {
    get() {
      return [...cookies].map(([key, value]) => `${key}=${value}`).join("; ");
    },
    set(value) {
      writes.push(value);
      const [pair] = value.split(";");
      const separator = pair.indexOf("=");
      const key = pair.slice(0, separator);
      if (/max-age=0(?:;|$)/i.test(value)) cookies.delete(key);
      else cookies.set(key, pair.slice(separator + 1));
    },
  });
  Object.defineProperties(globalThis, {
    window: { value: {}, configurable: true },
    document: { value: document, configurable: true },
    localStorage: {
      value: {
        getItem: (key) => storage.get(key) ?? null,
        setItem: (key, value) => storage.set(key, value),
        removeItem: (key) => storage.delete(key),
      },
      configurable: true,
    },
  });
  t.after(() => {
    for (const key of Object.keys(saved)) {
      if (saved[key]) Object.defineProperty(globalThis, key, saved[key]);
      else delete globalThis[key];
    }
  });
  return { storage, cookies, writes };
}

test("existing port-local login migrates to its own cookie without changing the other service", (t) => {
  const f = browserFixture(t);
  assert.equal(readAuthToken(), "local-token");
  assert.equal(f.cookies.get(AUTH_COOKIE_NAME), "local-token");
  assert.equal(f.cookies.get(LEGACY_AUTH_COOKIE_NAME), "other-port-token");
  assert.equal(f.writes.length, 1);
  assert.match(f.writes[0], /SameSite=Lax/);
  readAuthToken();
  assert.equal(f.writes.length, 1, "polling must not rewrite an unchanged cookie");
});

test("login and logout affect only this app's cookie and localStorage", (t) => {
  const f = browserFixture(t);
  storeAuthToken("next-token");
  assert.equal(f.storage.get(TOKEN_STORAGE_KEY), "next-token");
  assert.equal(f.cookies.get(AUTH_COOKIE_NAME), "next-token");
  clearAuthToken();
  assert.equal(f.storage.has(TOKEN_STORAGE_KEY), false);
  assert.equal(f.cookies.has(AUTH_COOKIE_NAME), false);
  assert.equal(f.cookies.get(LEGACY_AUTH_COOKIE_NAME), "other-port-token");
  assert.equal(
    f.writes.some((value) => value.startsWith(`${LEGACY_AUTH_COOKIE_NAME}=`)),
    false,
  );
});

test("server-side token reads remain empty without accessing browser storage", () => {
  assert.equal(typeof window, "undefined");
  assert.equal(readAuthToken(), null);
});
