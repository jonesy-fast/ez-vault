// Classic worker script. Cache-first for same-origin GET; vault files (.ezv) always go to the network.
const VERSION = "aa59f0b7";
const CACHE = `ez-vault-${VERSION}`;
const FILES = ["./", "index.html", "app.js", "vault-core.js", "eff-words.js", "version.js", "manifest.json", "icon.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: "reload" })))).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("ez-vault-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== self.location.origin || url.pathname.endsWith(".ezv")) return; // browser handles it: network, never cached
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
});
