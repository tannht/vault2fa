// App-shell cache so codes work offline. Bump CACHE when shipping new files. API calls always go to network.
const CACHE = "vault2fa-v24";
const SHELL = ["./", "index.html", "app.js", "i18n.js", "config.js", "analytics.js", "core/index.js", "core/errors.js", "core/otp.js", "core/quick.js", "core/vault.js", "core/sync.js", "style.css", "manifest.json", "icon.svg", "favicon-32.png", "icon-180.png", "icon-192.png", "icon-512.png", "icon-maskable-512.png"];
self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  // network-first so updates land; cache fallback when offline
  e.respondWith(fetch(e.request).then((r) => { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); return r; }).catch(() => caches.match(e.request)));
});
