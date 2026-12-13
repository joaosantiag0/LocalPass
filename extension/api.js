// Helpers comuns da extensão. Não há HTTP: nenhum fetch para loopback, nenhum
// token de cofre. A conexão é exclusivamente pelo Native Messaging host
// (native.js), em macOS + Chrome neste corte.

const LP_LEGACY_KEYS = [
  "token",
  "baseUrl",
  "extToken",
  "extTokenExpires",
  "extOrigin",
  // Credencial HMAC simétrica da 0.3.0 (protocolo v1). O esquema v2 usa
  // assinatura; o segredo antigo é apagado no upgrade.
  "lpDeviceSecret",
];

// Upgrade 0.1.x/0.2.x: remove token principal, token escopado e base URL HTTP.
async function lpMigrateLegacy() {
  try {
    await chrome.storage.local.remove(LP_LEGACY_KEYS);
  } catch (_) {}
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

function lpBrowserName() {
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  let browser = "Chrome";
  if (/Edg\//.test(ua)) browser = "Edge";
  else if (/Brave/.test(ua)) browser = "Brave";
  else if (/Chromium/.test(ua)) browser = "Chromium";
  let os = "";
  if (/Mac OS X/.test(ua)) os = "macOS";
  else if (/Windows/.test(ua)) os = "Windows";
  else if (/Linux/.test(ua)) os = "Linux";
  return os ? `${browser} (${os})` : browser;
}
