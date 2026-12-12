// Client HTTP da extensão. Fala apenas com o loopback pareado e guarda somente
// a credencial escopada da extensão — nunca o token principal do dashboard.
const DEFAULT_BASE = "http://127.0.0.1:17890";
const PAIR_STORAGE_KEYS = ["extToken", "extTokenExpires", "extOrigin"];

async function fetchWithTimeout(url, opts = {}, timeoutMs = 4000) {
  const controller = new AbortController();
  const tid = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: controller.signal, credentials: "omit", cache: "no-store" });
  } finally {
    clearTimeout(tid);
  }
}

// Base fixa em loopback: não há campo livre para envenenar o destino.
function lpBaseUrl() {
  return DEFAULT_BASE;
}

async function lpGetToken() {
  const data = await chrome.storage.local.get(["extToken", "extTokenExpires"]);
  const token = data.extToken || "";
  const expires = Number(data.extTokenExpires || 0);
  if (!token) return "";
  if (expires && Date.now() > expires) {
    await lpClearToken();
    return "";
  }
  return token;
}

async function lpSetToken(token, expiresAt) {
  const expires = expiresAt ? Date.parse(expiresAt) : 0;
  await chrome.storage.local.set({ extToken: token, extTokenExpires: expires });
}

async function lpClearToken() {
  await chrome.storage.local.remove(PAIR_STORAGE_KEYS);
}

// Upgrade 0.1.x: remove o token principal e a base URL antigos do storage.
async function lpMigrateLegacy() {
  const legacy = await chrome.storage.local.get(["token", "baseUrl"]);
  const remove = [];
  if (legacy.token) remove.push("token");
  if (legacy.baseUrl) remove.push("baseUrl");
  if (remove.length) await chrome.storage.local.remove(remove);
}

async function lpHasToken() {
  return Boolean(await lpGetToken());
}

async function lpFetchStatus() {
  const res = await fetchWithTimeout(`${lpBaseUrl()}/api/status`, {}, 2500);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function lpApi(path, opts = {}, auth = true, clearOn401 = true) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  let usedToken = "";
  if (auth) {
    usedToken = await lpGetToken();
    if (usedToken) headers.Authorization = `Bearer ${usedToken}`;
  }
  const res = await fetchWithTimeout(`${lpBaseUrl()}${path}`, { ...opts, headers }, 5000);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && clearOn401 && usedToken) {
    // Só apaga se o token usado ainda for o atual (evita corrida com uma
    // rotação de token feita por outro request de unlock).
    const current = await chrome.storage.local.get(["extToken"]);
    if ((current.extToken || "") === usedToken) {
      await lpClearToken();
    }
  }
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

async function lpPair(code) {
  const res = await fetchWithTimeout(
    `${lpBaseUrl()}/api/extension/pair`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: String(code || "").trim() }),
    },
    5000
  );
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "pareamento falhou");
  await lpSetToken(data.token, data.expiresAt);
  await chrome.storage.local.set({ extOrigin: data.origin || "" });
  return data;
}

async function lpUnlock(password) {
  // O servidor desbloqueia internamente e devolve apenas a credencial da extensão.
  const data = await lpApi(
    "/api/extension/unlock",
    { method: "POST", body: JSON.stringify({ password }) },
    true,
    false
  );
  await lpSetToken(data.token, data.expiresAt);
  return data;
}

async function lpExtensionStatus() {
  return lpApi("/api/extension/status", {}, true);
}

function isWebURL(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function originFromURL(url) {
  if (!isWebURL(url)) return "";
  try {
    return new URL(url).origin;
  } catch {
    return "";
  }
}

function hostFromURL(url) {
  const origin = originFromURL(url);
  if (!origin) return "";
  try {
    return new URL(origin).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}
