// Serves the encrypted site to a browser that holds the key. Without the key
// every request goes to the network as usual.
const STORE = "sealed-files";
let state;

const shelf = () =>
  new Promise((resolve, reject) => {
    const open = indexedDB.open("preview", 1);

    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
const savedKey = async () => {
  const db = await shelf();

  return new Promise((resolve, reject) => {
    const get = db.transaction("keys").objectStore("keys").get("key");

    get.onsuccess = () => resolve(get.result);
    get.onerror = () => reject(get.error);
  }).finally(() => db.close());
};
const unseal = (key, data) => crypto.subtle.decrypt({ iv: data.slice(0, 12), name: "AES-GCM" }, key, data.slice(12));

const load = async () => {
  const key = await savedKey();

  if (!key) return undefined;

  const answer = await fetch("/sealed/list", { cache: "no-cache" });

  if (!answer.ok) throw new Error(`list: ${answer.status}`);

  const list = JSON.parse(new TextDecoder().decode(await unseal(key, await answer.arrayBuffer())));
  const names = new Set(Object.values(list).map(({ name }) => name));
  const store = await caches.open(STORE);

  // Files of an older version are of no use any more.
  for (const request of await store.keys()) if (!names.has(request.url.split("/").pop())) store.delete(request);

  return { key, list };
};
const ready = (fresh) => {
  if (!state || fresh) {
    const before = state;

    state = load().catch((error) => {
      // Offline for a moment: the last list still works. A changed password does not.
      if (before && error.name !== "OperationError") return before;
      state = undefined;

      return undefined;
    });
  }

  return state;
};

const sealed = async (name) => {
  const url = `/sealed/${name}`;
  const store = await caches.open(STORE);
  const kept = await store.match(url);

  if (kept) return kept.arrayBuffer();

  const answer = await fetch(url);

  if (!answer.ok) throw new Error(`${answer.status}`);
  store.put(url, answer.clone()).catch(() => undefined);

  return answer.arrayBuffer();
};

const serve = async (request, path) => {
  const page = request.mode === "navigate";
  const now = await ready(page && request.destination === "document");

  if (!now) return fetch(request);

  const { key, list } = now;
  const entry = list[path] ?? list[`${path.replace(/\/$/, "")}/index.html`] ?? list[`${path}.html`];
  const found = entry ?? (page ? list["/404.html"] : undefined);

  if (!found) return new Response("Not found", { status: 404 });

  let data = await unseal(key, await sealed(found.name));

  if (found.gz) data = await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();

  const headers = { "Accept-Ranges": "bytes", "Cache-Control": "no-cache", "Content-Type": found.type };
  const range = /^bytes=(\d+)-(\d*)$/.exec(request.headers.get("range") ?? "");

  if (range) {
    const start = Number(range[1]);
    const end = Math.min(range[2] ? Number(range[2]) : data.byteLength - 1, data.byteLength - 1);

    return new Response(data.slice(start, end + 1), { headers: { ...headers, "Content-Range": `bytes ${start}-${end}/${data.byteLength}` }, status: 206 });
  }

  return new Response(data, { headers, status: entry ? 200 : 404 });
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));
self.addEventListener("message", ({ data, ports }) => {
  if (data === "again") ready(true).then((now) => ports[0].postMessage(Boolean(now)));
});
self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);

  if (url.origin !== self.location.origin || (request.method !== "GET" && request.method !== "HEAD") || /^\/(?:unlock|sealed)(?:\/|-sw\.js|$)/.test(url.pathname)) return;
  event.respondWith(serve(request, decodeURIComponent(url.pathname)));
});
