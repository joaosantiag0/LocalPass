// Service worker da extensão: metadados, badge e preenchimento mediado pelo
// popup, tudo pelo Native Messaging host. Nenhum fetch, nenhum token.
importScripts("api.js", "devicekey.js", "native.js");

lpMigrateLegacy().catch(() => {});

function isExtensionPage(sender) {
  return Boolean(
    sender &&
      sender.id === chrome.runtime.id &&
      typeof sender.url === "string" &&
      sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`) &&
      !sender.tab
  );
}

function isContentScript(sender) {
  return Boolean(sender && sender.id === chrome.runtime.id && sender.tab);
}

function errorCode(e) {
  return String(e?.code || "");
}

async function setBadge(tabId, count) {
  if (!tabId) return;
  try {
    const text = count > 0 ? String(count) : "";
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#2563eb" });
    const title =
      count > 0
        ? `LocalPass: ${count} ${count === 1 ? "credencial" : "credenciais"} disponível`
        : "LocalPass";
    await chrome.action.setTitle({ tabId, title });
  } catch (_) {}
}

async function clearBadge(tabId) {
  if (!tabId) return;
  try {
    await chrome.action.setBadgeText({ tabId, text: "" });
    await chrome.action.setTitle({ tabId, title: "LocalPass" });
  } catch (_) {}
}

async function checkAndSetBadgeForUrl(tabId, url) {
  if (!tabId || !isWebURL(url) || !url.startsWith("https://")) {
    await clearBadge(tabId);
    return 0;
  }
  try {
    const st = await lpNativeStatus();
    if (!st.paired || !st.unlocked) {
      await clearBadge(tabId);
      return 0;
    }
    const origin = originFromURL(url);
    if (!origin) {
      await clearBadge(tabId);
      return 0;
    }
    const res = await lpNativeMatch(origin);
    const count = Array.isArray(res?.creds) ? res.creds.length : 0;
    await setBadge(tabId, count);
    return count;
  } catch (_) {
    await clearBadge(tabId);
    return 0;
  }
}

async function updateActiveTabBadge() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id && tab.url) {
      await checkAndSetBadgeForUrl(tab.id, tab.url);
    }
  } catch (_) {}
}

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    if (tab?.url) await checkAndSetBadgeForUrl(tab.id, tab.url);
  } catch (_) {}
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" || changeInfo.url) {
    if (tab?.url) checkAndSetBadgeForUrl(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => clearBadge(tabId));

async function activeTabInfo() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) return null;
  const origin = originFromURL(tab.url);
  if (!origin) return null;
  return { tabId: tab.id, origin, url: tab.url, frameId: 0 };
}

async function fillActiveTab(itemId, accountIndex) {
  const info = await activeTabInfo();
  if (!info) throw new Error("Abra uma página HTTPS para preencher");
  if (!info.origin.startsWith("https://")) {
    const err = new Error("Preenchimento bloqueado em páginas HTTP");
    err.code = "http_blocked";
    throw err;
  }

  // 1) grant de uso único + 2) resgate, ambos pelo host nativo. O segredo fica
  // somente neste service worker até a entrega ao content script da aba.
  const secret = await lpNativeFill(
    itemId,
    Number(accountIndex) || 0,
    info.origin,
    info.tabId,
    info.frameId
  );

  // 3) entrega ao content script da aba, que preenche os campos. O popup recebe
  // o que foi realmente preenchido (sem segredo).
  let result;
  try {
    result = await chrome.tabs.sendMessage(
      info.tabId,
      {
        type: "fillCredential",
        requestId: `${itemId}:${Date.now()}`,
        origin: info.origin,
        username: secret.username || "",
        password: secret.password || "",
        totpCode: secret.totpCode || "",
      },
      { frameId: info.frameId }
    );
  } catch (e) {
    const err = new Error("Não foi possível preencher: recarregue a página e tente de novo");
    err.code = "content_unreachable";
    throw err;
  }
  if (!result?.ok) {
    const err = new Error("Nenhum campo de usuário/senha/2FA encontrado nesta página");
    err.code = "fill_no_fields";
    throw err;
  }
  return {
    ok: true,
    partial: Boolean(result.missing && result.missing.length),
    filled: result.filled || {},
    missing: result.missing || [],
  };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!sender || sender.id !== chrome.runtime.id) {
        sendResponse({ ok: false, error: "remetente inválido" });
        return;
      }

      // Conteúdo da página nunca pede unlock/match/fill; só o popup (página da
      // extensão) e o content script para badge (sem segredo).
      if (!isExtensionPage(sender) && !isContentScript(sender)) {
        sendResponse({ ok: false, error: "remetente inválido" });
        return;
      }

      if (isContentScript(sender)) {
        if (msg.type === "badgeCheck") {
          const tabId = sender.tab?.id;
          const url = sender.tab?.url || "";
          const count = tabId ? await checkAndSetBadgeForUrl(tabId, url) : 0;
          sendResponse({ ok: true, count });
          return;
        }
        sendResponse({ ok: false, error: "mensagem não permitida para content script" });
        return;
      }

      if (msg.type === "status") {
        try {
          sendResponse({ ok: true, status: await lpNativeStatus() });
        } catch (e) {
          sendResponse({
            ok: false,
            offline: errorCode(e) === "app_offline",
            code: errorCode(e),
            error: e.message || "LocalPass offline",
          });
        }
        return;
      }

      if (msg.type === "paired") {
        sendResponse({ ok: true, paired: await lpHasDevice() });
        return;
      }

      if (msg.type === "pair") {
        try {
          const res = await lpNativePair(msg.code);
          await updateActiveTabBadge();
          sendResponse({ ok: true, origin: res.origin });
        } catch (e) {
          sendResponse({ ok: false, code: errorCode(e), error: e.message || "pareamento falhou" });
        }
        return;
      }

      if (msg.type === "unpair") {
        await lpNativeUnpair();
        await updateActiveTabBadge();
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "unlock") {
        try {
          await lpNativeUnlock(msg.password);
          await updateActiveTabBadge();
          sendResponse({ ok: true });
        } catch (e) {
          sendResponse({ ok: false, code: errorCode(e), error: e.message || "senha incorreta" });
        }
        return;
      }

      if (msg.type === "lock") {
        // Só confirma o bloqueio se o daemon confirmar.
        try {
          await lpNativeLock();
        } catch (e) {
          sendResponse({ ok: false, code: errorCode(e), error: e.message || "falha ao bloquear no servidor" });
          return;
        }
        await updateActiveTabBadge();
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "matchForActiveTab") {
        const info = await activeTabInfo();
        if (!info) {
          sendResponse({ ok: true, creds: [], origin: "" });
          return;
        }
        if (!info.origin.startsWith("https://")) {
          sendResponse({ ok: true, creds: [], origin: info.origin, httpBlocked: true });
          return;
        }
        try {
          const res = await lpNativeMatch(info.origin);
          const creds = Array.isArray(res?.creds) ? res.creds : [];
          await setBadge(info.tabId, creds.length);
          sendResponse({ ok: true, creds, origin: info.origin, tabId: info.tabId });
        } catch (e) {
          sendResponse({
            ok: false,
            locked: errorCode(e) === "locked",
            unauthorized: errorCode(e) === "unauthorized",
            notPaired:
              errorCode(e) === "not_paired" ||
              errorCode(e) === "device_revoked" ||
              errorCode(e) === "device_expired",
            offline: errorCode(e) === "app_offline",
            code: errorCode(e),
            error: e.message || "falha ao consultar",
          });
        }
        return;
      }

      if (msg.type === "fill") {
        try {
          const result = await fillActiveTab(msg.itemId, msg.accountIndex);
          sendResponse(result);
        } catch (e) {
          sendResponse({ ok: false, code: errorCode(e), error: e.message || "falha ao preencher" });
        }
        return;
      }

      if (msg.type === "openDashboard") {
        // Abrir o dashboard é uma ação explícita do usuário; nenhum segredo vai
        // no request.
        await chrome.tabs.create({ url: "http://127.0.0.1:17890" });
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "clearBadge") {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tab?.id) await clearBadge(tab.id);
        sendResponse({ ok: true });
        return;
      }

      sendResponse({ ok: false, error: "unknown message type" });
    } catch (e) {
      sendResponse({ ok: false, code: errorCode(e), error: e.message });
    }
  })();
  return true;
});
