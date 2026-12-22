// Cliente do Native Messaging host. A extensão não fala HTTP com o LocalPass:
// o host (com.localpass.host) repassa as mensagens ao socket do daemon.
//
// Pareamento v2: a extensão gera um par Ed25519 (ou ECDSA P-256, fallback)
// com WebCrypto, envia SÓ a chave pública no `pair` e guarda a chave privada
// não-extraível como CryptoKey no IndexedDB. Cada sessão do host recebe um
// nonce e a extensão assina versão-do-protocolo + nonce; o daemon verifica com
// a chave pública. Nenhum segredo simétrico de dispositivo existe no servidor.

const LP_NATIVE_HOST = "com.localpass.host";
const LP_DEVICE_KEYS = ["lpDeviceId", "lpDeviceName", "lpDeviceOrigin", "lpDeviceAlg"];
// Segredo HMAC da 0.3.0 (protocolo v1): removido do perfil no upgrade.
const LP_LEGACY_DEVICE_KEYS = ["lpDeviceSecret"];
const LP_PROTOCOL_VERSION = 2;

const LP_IDB_NAME = "localpass-device";
const LP_IDB_VERSION = 1;
const LP_IDB_STORE = "keys";
const LP_KEY_ID = "device-signing-key";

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

// ---------------------------------------------------------
// IndexedDB: só a CryptoKey privada (não-extraível) e metadados públicos
// ---------------------------------------------------------
let lpIdbPromise = null;

function lpIdbOpen() {
  if (lpIdbPromise) return lpIdbPromise;
  lpIdbPromise = new Promise((resolve, reject) => {
    let req;
    try {
      req = indexedDB.open(LP_IDB_NAME, LP_IDB_VERSION);
    } catch (e) {
      reject(e);
      return;
    }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(LP_IDB_STORE)) {
        db.createObjectStore(LP_IDB_STORE, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB indisponível"));
    req.onblocked = () => reject(new Error("IndexedDB bloqueado por outra aba"));
  }).catch((e) => {
    lpIdbPromise = null;
    throw e;
  });
  return lpIdbPromise;
}

async function lpIdbGet(key) {
  const db = await lpIdbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(LP_IDB_STORE, "readonly");
    const req = tx.objectStore(LP_IDB_STORE).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error("falha ao ler a chave do dispositivo"));
  });
}

async function lpIdbPut(record) {
  const db = await lpIdbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(LP_IDB_STORE, "readwrite");
    tx.objectStore(LP_IDB_STORE).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("falha ao guardar a chave do dispositivo"));
    tx.onabort = () => reject(tx.error || new Error("gravação da chave abortada"));
  });
}

async function lpIdbDelete(key) {
  const db = await lpIdbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(LP_IDB_STORE, "readwrite");
    tx.objectStore(LP_IDB_STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("falha ao apagar a chave do dispositivo"));
  });
}

async function lpSaveSigningKey(key) {
  await lpIdbPut({
    id: LP_KEY_ID,
    privateKey: key.privateKey,
    alg: key.alg,
    publicKeyB64: key.publicKeyB64,
    createdAt: Date.now(),
  });
}

async function lpGetSigningKey() {
  try {
    return await lpIdbGet(LP_KEY_ID);
  } catch (_) {
    return null;
  }
}

async function lpDeleteSigningKey() {
  try {
    await lpIdbDelete(LP_KEY_ID);
  } catch (_) {}
}

// ---------------------------------------------------------
// Metadados do dispositivo (públicos; a chave privada nunca vai ao storage)
// ---------------------------------------------------------
async function lpDeviceCreds() {
  const data = await chrome.storage.local.get(LP_DEVICE_KEYS);
  return {
    id: data.lpDeviceId || "",
    name: data.lpDeviceName || "",
    origin: data.lpDeviceOrigin || "",
    alg: data.lpDeviceAlg || "",
  };
}

async function lpSaveDevice(deviceId, name, origin, alg) {
  await chrome.storage.local.set({
    lpDeviceId: deviceId,
    lpDeviceName: name || "",
    lpDeviceOrigin: origin || "",
    lpDeviceAlg: alg || "",
  });
}

async function lpClearDevice() {
  await chrome.storage.local.remove([...LP_DEVICE_KEYS, ...LP_LEGACY_DEVICE_KEYS]);
  await lpDeleteSigningKey();
}

async function lpHasDevice() {
  const creds = await lpDeviceCreds();
  if (!creds.id) return false;
  const key = await lpGetSigningKey();
  return Boolean(key && key.privateKey);
}

// ---------------------------------------------------------
// Porta nativa
// ---------------------------------------------------------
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

// lpEnsureSession faz hello + auth (quando há dispositivo e chave salvos).
// Devolve {paired, unlocked, vaultExists}. Nunca devolve chave nem segredo.
async function lpEnsureSession() {
  if (lpNative.ready) return lpNative.ready;
  lpNative.ready = (async () => {
    const creds = await lpDeviceCreds();
    const key = creds.id ? await lpGetSigningKey() : null;
    const hello = await lpNativeRaw("hello", {
      origin: lpExtensionOrigin(),
      deviceId: creds.id,
      name: creds.name || lpBrowserName(),
      version: LP_PROTOCOL_VERSION,
    });
    if (Number(hello.protocol) !== LP_PROTOCOL_VERSION) {
      throw lpOfflineError(
        "Versão do protocolo nativo incompatível; atualize a extensão e o LocalPass.",
        "protocol_mismatch"
      );
    }
    if (!creds.id || !key || !key.privateKey) {
      // Upgrade do esquema HMAC v1 ou IndexedDB apagado: sem chave privada não
      // há como assinar; exige re-pareamento (e limpa qualquer segredo antigo).
      if (creds.id) await lpClearDevice();
      return { paired: false, unlocked: false, vaultExists: Boolean(hello.vaultExists) };
    }
    if (!hello.paired) {
      await lpClearDevice();
      return { paired: false, unlocked: false, vaultExists: Boolean(hello.vaultExists) };
    }
    const signature = await LPDeviceKey.signChallenge(key.privateKey, hello.nonce);
    let auth;
    try {
      auth = await lpNativeRaw("auth", {
        deviceId: creds.id,
        nonce: hello.nonce,
        signature,
      });
    } catch (e) {
      if (e.code === "device_revoked" || e.code === "not_paired" || e.code === "device_expired") {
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
    // Dispositivo revogado/expirado no dashboard: apaga a credencial local e
    // força um novo hello para o popup cair no fluxo de pareamento.
    if (e.code === "device_revoked" || e.code === "not_paired" || e.code === "device_expired") {
      await lpClearDevice();
      lpNative.ready = null;
    }
    throw e;
  }
}

async function lpNativePair(code, name) {
  // Lê o dispositivo anterior ANTES do hello: se ele foi invalidado (ex.:
  // IndexedDB apagado, migração v1), lpEnsureSession pode limpar o storage e
  // ainda assim queremos mandar previousDeviceId para apagar a linha órfã.
  const previous = await lpDeviceCreds();
  // Garante o hello (nonce/origem) antes de enviar o código. Uma sessão antiga
  // pode falhar; o pareamento em si só precisa da origem e do código.
  await lpEnsureSession().catch((e) => {
    if (e.code === "app_offline" || e.code === "protocol_mismatch") throw e;
  });
  const key = await LPDeviceKey.generateSigningKey();
  const res = await lpNativeRaw("pair", {
    code: String(code || "").trim(),
    name: name || lpBrowserName(),
    alg: key.alg,
    publicKey: key.publicKeyB64,
    previousDeviceId: previous.id || "",
  });
  if (!res.deviceId || res.deviceSecret) {
    throw lpOfflineError("resposta de pareamento inválida", "pair_failed");
  }
  // Só grava a chave nova depois que o servidor confirmou: uma falha de
  // pareamento não destrói a credencial anterior.
  await lpSaveSigningKey(key);
  await lpSaveDevice(res.deviceId, res.name || name, res.origin, key.alg);
  lpNative.ready = null; // próxima chamada refaz hello+auth com o novo device
  return res;
}

async function lpNativeUnpair() {
  await lpClearDevice();
  // Derruba a sessão autenticada na hora: fecha o socket/porta nativa em vez de
  // deixar unlock/match/fill vivos até o service worker morrer.
  lpResetNative(null, lpOfflineError("pareamento esquecido neste navegador", "not_paired"));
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

// Qualquer mudança de pareamento no storage.local (por exemplo, "esquecer
// pareamento" ou um pareamento feito na página de opções) invalida a sessão
// autenticada em memória e a porta nativa. Sem isso, o service worker
// continuaria respondendo unlock/match/fill com a credencial antiga.
if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    const touched = [...LP_DEVICE_KEYS, ...LP_LEGACY_DEVICE_KEYS].some((key) => key in changes);
    if (!touched) return;
    lpResetNative(null, lpOfflineError("pareamento alterado neste navegador", "session_reset"));
  });
}
