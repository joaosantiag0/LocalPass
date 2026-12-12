// Cliente do Native Messaging host. A extensão não fala HTTP com o LocalPass:
// o host (com.localpass.host) repassa as mensagens ao socket do daemon.
//
// Pareamento: o daemon entrega deviceId + deviceSecret uma única vez, pelo
// socket. Depois disso, cada sessão do host recebe um nonce e a extensão prova
// a credencial com HMAC-SHA256; o segredo nunca volta a trafegar.

const LP_NATIVE_HOST = "com.localpass.host";
const LP_DEVICE_KEYS = ["lpDeviceId", "lpDeviceSecret", "lpDeviceName", "lpDeviceOrigin"];
const LP_PROTOCOL_LABEL = "localpass-nmh-v1";

const lpNative = {
  port: null,
  seq: 0,
  pending: new Map(),
  ready: null,
  lastError: "",
};

function lpOfflineError(message, code = "app_offline") {
  const err = new Error(message || "O app LocalPass não está respondendo.");
  err.code = code;
  return err;
}

function lpNativeError(msg) {
  const err = new Error(msg?.error || "falha no host nativo");
  err.code = msg?.code || "native_error";
  return err;
}

function lpHexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (!/^[0-9a-f]+$/i.test(clean) || clean.length % 2 !== 0) return new Uint8Array();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function lpBytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function lpChallengeMAC(secretHex, nonce) {
  const raw = lpHexToBytes(secretHex);
  if (!raw.length) throw lpOfflineError("credencial do dispositivo inválida", "not_paired");
  const key = await crypto.subtle.importKey(
    "raw",
    raw,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const msg = new TextEncoder().encode(`${LP_PROTOCOL_LABEL}\n${nonce}`);
  const sig = await crypto.subtle.sign("HMAC", key, msg);
  return lpBytesToHex(new Uint8Array(sig));
}

async function lpDeviceCreds() {
  const data = await chrome.storage.local.get(LP_DEVICE_KEYS);
  return {
    id: data.lpDeviceId || "",
    secret: data.lpDeviceSecret || "",
    name: data.lpDeviceName || "",
    origin: data.lpDeviceOrigin || "",
  };
}

async function lpSaveDevice(deviceId, deviceSecret, name, origin) {
  await chrome.storage.local.set({
    lpDeviceId: deviceId,
    lpDeviceSecret: deviceSecret,
    lpDeviceName: name || "",
    lpDeviceOrigin: origin || "",
  });
}

async function lpClearDevice() {
  await chrome.storage.local.remove(LP_DEVICE_KEYS);
}

async function lpHasDevice() {
  const creds = await lpDeviceCreds();
  return Boolean(creds.id && creds.secret);
}

function lpResetNative(port, err) {
  if (port && lpNative.port !== port) return;
  if (lpNative.port) {
    try {
      lpNative.port.disconnect();
    } catch (_) {}
  }
  lpNative.port = null;
  lpNative.ready = null;
  const failure = err || lpOfflineError("O host nativo desconectou. Abra o LocalPass e tente novamente.");
  lpNative.lastError = failure.message || String(failure);
  for (const pending of lpNative.pending.values()) {
    try {
      pending.reject(failure);
    } catch (_) {}
  }
  lpNative.pending.clear();
}

function lpNativePort() {
  if (lpNative.port) return lpNative.port;
  let port;
  try {
    port = chrome.runtime.connectNative(LP_NATIVE_HOST);
  } catch (e) {
    throw lpOfflineError(`Não foi possível iniciar o host nativo: ${e?.message || e}`);
  }
  lpNative.port = port;
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "fatal") {
      lpResetNative(port, lpOfflineError(msg.error, msg.code || "app_offline"));
      return;
    }
    const id = msg.id;
    if (!id || !lpNative.pending.has(id)) return;
    const pending = lpNative.pending.get(id);
    lpNative.pending.delete(id);
    if (msg.ok) pending.resolve(msg.data || {});
    else pending.reject(lpNativeError(msg));
  });
  port.onDisconnect.addListener(() => {
    const detail = chrome.runtime.lastError?.message || "host nativo encerrou";
    lpResetNative(port, lpOfflineError(`LocalPass offline: ${detail}`, "app_offline"));
  });
  return port;
}

function lpNativeRaw(type, data) {
  const port = lpNativePort();
  const id = `r${++lpNative.seq}`;
  return new Promise((resolve, reject) => {
    lpNative.pending.set(id, { resolve, reject });
    try {
      port.postMessage({ id, type, data: data || {} });
    } catch (e) {
      lpNative.pending.delete(id);
      lpResetNative(port, lpOfflineError(`Falha ao falar com o host nativo: ${e?.message || e}`));
      reject(lpOfflineError(`Falha ao falar com o host nativo: ${e?.message || e}`));
    }
  });
}

function lpExtensionOrigin() {
  return `chrome-extension://${chrome.runtime.id}`;
}

// lpEnsureSession faz hello + auth (quando há dispositivo salvo). Devolve
// {paired, unlocked, vaultExists}. Nunca devolve o segredo.
async function lpEnsureSession() {
  if (lpNative.ready) return lpNative.ready;
  lpNative.ready = (async () => {
    const creds = await lpDeviceCreds();
    const hello = await lpNativeRaw("hello", {
      origin: lpExtensionOrigin(),
      deviceId: creds.id,
      name: creds.name || lpBrowserName(),
      version: 1,
    });
    if (!creds.id || !creds.secret) {
      return { paired: false, unlocked: false, vaultExists: Boolean(hello.vaultExists) };
    }
    if (!hello.paired) {
      await lpClearDevice();
      return { paired: false, unlocked: false, vaultExists: Boolean(hello.vaultExists) };
    }
    const mac = await lpChallengeMAC(creds.secret, hello.nonce);
    let auth;
    try {
      auth = await lpNativeRaw("auth", { deviceId: creds.id, nonce: hello.nonce, mac });
    } catch (e) {
      if (e.code === "device_revoked" || e.code === "not_paired") {
        await lpClearDevice();
        return { paired: false, unlocked: false, vaultExists: Boolean(hello.vaultExists) };
      }
      throw e;
    }
    return { paired: true, unlocked: Boolean(auth.unlocked), vaultExists: Boolean(auth.vaultExists) };
  })().catch((e) => {
    lpNative.ready = null;
    throw e;
  });
  return lpNative.ready;
}

async function lpNativeStatus() {
  return lpEnsureSession();
}

async function lpNativeCall(type, data) {
  const session = await lpEnsureSession();
  if (!session.paired) {
    const err = new Error("Navegador não pareado com o LocalPass");
    err.code = "not_paired";
    throw err;
  }
  try {
    return await lpNativeRaw(type, data);
  } catch (e) {
    // Dispositivo revogado no dashboard: apaga a credencial local e força um
    // novo hello para o popup cair no fluxo de pareamento.
    if (e.code === "device_revoked" || e.code === "not_paired") {
      await lpClearDevice();
      lpNative.ready = null;
    }
    throw e;
  }
}

async function lpNativePair(code, name) {
  // Garante o hello (nonce/origem) antes de enviar o código.
  await lpEnsureSession().catch((e) => {
    if (e.code === "app_offline") throw e;
    // Sem dispositivo, hello não falha; falhas de auth antiga não impedem parear.
  });
  const res = await lpNativeRaw("pair", {
    code: String(code || "").trim(),
    name: name || lpBrowserName(),
  });
  await lpSaveDevice(res.deviceId, res.deviceSecret, res.name || name, res.origin);
  lpNative.ready = null; // próxima chamada refaz hello+auth com o novo device
  return res;
}

async function lpNativeUnpair() {
  await lpClearDevice();
  lpNative.ready = null;
}

async function lpNativeUnlock(password) {
  return lpNativeCall("unlock", { password });
}

async function lpNativeLock() {
  return lpNativeCall("lock", {});
}

async function lpNativeMatch(origin) {
  const res = await lpNativeCall("match", { origin });
  return res;
}

async function lpNativeFill(itemId, accountIndex, origin, tabId, frameId) {
  const grant = await lpNativeCall("fill.request", {
    itemId,
    accountIndex: Number(accountIndex) || 0,
    origin,
    tabId,
    frameId,
  });
  return lpNativeCall("fill.redeem", {
    grantId: grant.grantId,
    origin,
    tabId,
    frameId,
  });
}
