// Service worker da extensão: metadados, badge e preenchimento mediado pelo popup.
// Nenhum segredo é devolvido ao popup ou ao content script antes do gesto do usuário.
importScripts("api.js");

// Upgrade 0.1.x: apaga o token principal legado e a base URL livre.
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
    const st = await lpFetchStatus();
    if (!st || !st.unlocked || !(await lpHasToken())) {
      await clearBadge(tabId);
      return 0;
    }
    const origin = originFromURL(url);
    if (!origin) {
      await clearBadge(tabId);
      return 0;
    }
    const creds = await lpApi(`/api/extension/match?origin=${encodeURIComponent(origin)}`);
    const count = Array.isArray(creds) ? creds.length : 0;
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

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && ("extToken" in changes || "extTokenExpires" in changes)) {
    updateActiveTabBadge();
  }
});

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
  if (!info.origin.startsWith("https://")) throw new Error("Preenchimento bloqueado em páginas HTTP");

  // 1) grant de uso único vinculado a origem/aba/frame/item
  const { grantId } = await lpApi("/api/extension/fill", {
    method: "POST",
    body: JSON.stringify({
      itemId,
      accountIndex: Number(accountIndex) || 0,
      origin: info.origin,
      tabId: info.tabId,
      frameId: info.frameId,
    }),
  });

  // 2) resgate único: o segredo fica somente neste service worker
  const secret = await lpApi("/api/extension/fill/redeem", {
    method: "POST",
    body: JSON.stringify({
      grantId,
      origin: info.origin,
      tabId: info.tabId,
      frameId: info.frameId,
    }),
  });

  // 3) entrega ao content script da aba, que preenche os campos.
  // O popup recebe apenas {ok:true}; nunca recebe username/senha/TOTP.
  const result = await chrome.tabs.sendMessage(
    info.tabId,
    {
      type: "fillCredential",
      requestId: grantId,
      origin: info.origin,
      username: secret.username || "",
      password: secret.password || "",
      totpCode: secret.totpCode || "",
    },
    { frameId: info.frameId }
  );
  if (!result?.ok) {
    throw new Error("Não foi possível preencher os campos desta página");
  }
  return { ok: true };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!sender || sender.id !== chrome.runtime.id) {
        sendResponse({ ok: false, error: "remetente inválido" });
        return;
      }

      // Conteúdo da página nunca pede unlock/match/fill; só o popup (página da extensão).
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
          sendResponse({ ok: true, status: await lpFetchStatus() });
        } catch (e) {
          sendResponse({ ok: false, offline: true, error: e.message || "LocalPass offline" });
        }
        return;
      }

      if (msg.type === "paired") {
        sendResponse({ ok: true, paired: await lpHasToken() });
        return;
      }

      if (msg.type === "pair") {
        try {
          const res = await lpPair(msg.code);
          await updateActiveTabBadge();
          sendResponse({ ok: true, origin: res.origin });
        } catch (e) {
          sendResponse({ ok: false, error: e.message || "pareamento falhou" });
        }
        return;
      }

      if (msg.type === "unlock") {
        try {
          const res = await lpUnlock(msg.password);
          await updateActiveTabBadge();
          // Não devolver o token ao popup; ele já está no storage da extensão.
          sendResponse({ ok: true, expiresAt: res.expiresAt });
        } catch (e) {
          sendResponse({ ok: false, error: e.message || "senha incorreta" });
        }
        return;
      }

      if (msg.type === "lock") {
        // Só confirma o bloqueio se o servidor confirmar. Falha silenciosa aqui
        // fazia o popup afirmar "bloqueado" com o cofre ainda aberto.
        try {
          await lpApi("/api/extension/lock", { method: "POST" });
        } catch (e) {
          sendResponse({
            ok: false,
            error: e.message || "falha ao bloquear no servidor",
            status: e.status,
          });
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
          const creds = await lpApi(
            `/api/extension/match?origin=${encodeURIComponent(info.origin)}`
          );
          const count = Array.isArray(creds) ? creds.length : 0;
          await setBadge(info.tabId, count);
          sendResponse({ ok: true, creds: creds || [], origin: info.origin, tabId: info.tabId });
        } catch (e) {
          sendResponse({
            ok: false,
            locked: e.status === 423,
            unauthorized: e.status === 401,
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
          sendResponse({ ok: false, error: e.message || "falha ao preencher" });
        }
        return;
      }

      if (msg.type === "openDashboard") {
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
      sendResponse({ ok: false, error: e.message });
    }
  })();
  return true;
});
