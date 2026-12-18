// Decrypts the password-protected website. Written into the site by scripts/encrypt_site.mjs.
const BASE = "/sprucio/";
const PLAIN = new Set(["sw.js","robots.txt",".nojekyll","google13043c0c946fb89a.html"]);
const TYPES = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  json: "application/json", txt: "text/plain; charset=utf-8", xml: "application/xml", png: "image/png",
  avif: "image/avif", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", gif: "image/gif",
  svg: "image/svg+xml", ico: "image/x-icon", woff2: "font/woff2", webmanifest: "application/manifest+json",
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

function db() {
  return new Promise((ok, fail) => {
    const r = indexedDB.open("sprucio-gate", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => fail(r.error);
  });
}
async function readKey() {
  const d = await db();
  return new Promise((ok) => {
    const r = d.transaction("k").objectStore("k").get("key");
    r.onsuccess = () => ok(r.result || null);
    r.onerror = () => ok(null);
  });
}
async function clearKey() {
  const d = await db();
  d.transaction("k", "readwrite").objectStore("k").delete("key");
  cached = null;
}
let cached = null;
function getKey() { return (cached ||= readKey()); }
self.addEventListener("message", (e) => { if (e.data === "key") cached = null; });

self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(BASE)) return;
  let rel = decodeURIComponent(u.pathname.slice(BASE.length));
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  if (PLAIN.has(rel) || rel.endsWith(".enc")) return;
  e.respondWith(serve(e.request, u, rel));
});

async function decrypt(key, res) {
  const buf = new Uint8Array(await res.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
}

async function serve(req, u, rel) {
  const key = await getKey();
  if (!key) return fetch(req);
  const last = rel.split("/").pop();
  const hasExt = last.includes(".");
  const tries = hasExt ? [rel] : [rel + ".html", rel + "/index.html"];
  try {
    for (const t of tries) {
      const res = await fetch(BASE + (t.endsWith(".html") ? t + ".enc" : t));
      if (!res.ok) continue;
      if (t.endsWith("/index.html") && !hasExt) return Response.redirect(u.origin + u.pathname + "/" + u.search, 301);
      const body = await decrypt(key, res);
      return new Response(body, { status: 200, headers: { "Content-Type": TYPES[t.split(".").pop().toLowerCase()] || "application/octet-stream" } });
    }
    if (req.mode === "navigate") {
      const res = await fetch(BASE + "404.html.enc");
      if (res.ok) return new Response(await decrypt(key, res), { status: 404, headers: { "Content-Type": TYPES.html } });
    }
    return new Response("Not found", { status: 404 });
  } catch (err) {
    // A key that no longer opens the files (password changed): forget it and show the gate again.
    if (err && err.name === "OperationError") await clearKey();
    return fetch(req);
  }
}
