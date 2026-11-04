const DEFAULT_BASE = "http://127.0.0.1:17890";

async function fetchWithTimeout(url, opts = {}, timeoutMs = 2500) {
  const controller = new AbortController();
  const tid = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: controller.signal });
    clearTimeout(tid);
    return res;
  } catch (err) {
    clearTimeout(tid);
    throw err;
  }
}

async function lpGetConfig() {
  const data = await chrome.storage.local.get(["baseUrl", "token"]);
  return {
    baseUrl: (data.baseUrl || DEFAULT_BASE).replace(/\/$/, ""),
    token: data.token || "",
  };
}

async function lpSetBaseUrl(baseUrl) {
  await chrome.storage.local.set({ baseUrl: baseUrl.replace(/\/$/, "") });
}

async function lpCandidateBases() {
  const { baseUrl } = await lpGetConfig();
  return [...new Set([baseUrl, DEFAULT_BASE, "http://localhost:17890"])];
}

async function lpFetchStatus() {
  let lastErr = null;
  for (const base of await lpCandidateBases()) {
    try {
      const res = await fetchWithTimeout(`${base}/api/status`, { cache: "no-store" }, 2000);
      if (!res.ok) {
        lastErr = new Error(`HTTP ${res.status}`);
        continue;
      }
      const data = await res.json();
      await lpSetBaseUrl(base);
      return data;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("LocalPass offline");
}

async function lpApi(path, opts = {}, auth = true) {
  const { baseUrl, token } = await lpGetConfig();
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (auth && token) headers.Authorization = `Bearer ${token}`;
  const res = await fetchWithTimeout(`${baseUrl}${path}`, { ...opts, headers, cache: "no-store" }, 4000);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function lpUnlock(password) {
  const bases = await lpCandidateBases();
  let lastErr = null;
  for (const base of bases) {
    try {
      const res = await fetchWithTimeout(
        `${base}/api/vault/unlock`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password }),
          cache: "no-store",
        },
        3000
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Senha incorreta");
      await chrome.storage.local.set({ baseUrl: base, token: data.token });
      return data;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("LocalPass offline");
}

function isWebURL(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function hostFromURL(url) {
  if (!isWebURL(url)) return "";
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/^www\./, "");
    return h;
  } catch {
    return "";
  }
}

async function lpCheckAuthed() {
  try {
    await lpApi("/api/items");
    return true;
  } catch {
    return false;
  }
}
