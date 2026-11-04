// Service worker: preenche páginas (content script), gerencia badge e autenticação.
importScripts("api.js");

// Pending logins por aba (para sobreviver a redirecionamentos de login)
const pendingLogins = new Map();

chrome.tabs.onRemoved.addListener((tabId) => {
  pendingLogins.delete(tabId);
});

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
  if (!tabId || !url || !isWebURL(url)) {
    await clearBadge(tabId);
    return 0;
  }
  try {
    const st = await lpFetchStatus();
    if (!st || !st.unlocked) {
      await clearBadge(tabId);
      return 0;
    }
    const q = new URLSearchParams({ url });
    const creds = await lpApi(`/api/extension/match?${q}`);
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

// Atualiza badge ao alternar de aba
chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    if (tab?.url) {
      await checkAndSetBadgeForUrl(tab.id, tab.url);
    }
  } catch (_) {}
});

// Atualiza badge ao carregar ou alterar URL da aba
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" || changeInfo.url) {
    if (tab?.url) {
      checkAndSetBadgeForUrl(tabId, tab.url);
    }
  }
});

// Atualiza badge quando o cofre for desbloqueado ou bloqueado
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && ("token" in changes || "baseUrl" in changes)) {
    updateActiveTabBadge();
  }
});

// Fallback para salvar login via /api/items caso /api/extension/save não esteja disponível no servidor
async function saveViaItemsApi({ url, domain, username, password, label }) {
  const host = domain || hostFromURL(url);
  const account = {
    label: label || host || username || "Login",
    username: username || "",
    password: password || "",
    totp: "",
    notes: "",
  };

  let items = [];
  try {
    items = await lpApi("/api/items");
  } catch (_) {
    items = [];
  }

  let existing = null;
  if (Array.isArray(items)) {
    for (const sum of items) {
      if (sum.type !== "site") continue;
      try {
        const full = await lpApi(`/api/items/${sum.id}`);
        const d = full.site?.domain || hostFromURL(full.site?.url || "");
        if (d === host) {
          existing = full;
          break;
        }
      } catch (_) {}
    }
  }

  if (existing && existing.site) {
    if (!Array.isArray(existing.site.accounts)) {
      existing.site.accounts = [];
    }
    let updated = false;
    for (let i = 0; i < existing.site.accounts.length; i++) {
      const acc = existing.site.accounts[i];
      if ((acc.username || "").toLowerCase() === (username || "").toLowerCase()) {
        acc.password = password;
        if (label) acc.label = label;
        updated = true;
        break;
      }
    }
    if (!updated) {
      existing.site.accounts.push(account);
    }
    const res = await lpApi(`/api/items/${existing.id}`, {
      method: "PUT",
      body: JSON.stringify(existing),
    });
    return res?.id || existing.id;
  }

  const res = await lpApi("/api/items", {
    method: "POST",
    body: JSON.stringify({
      type: "site",
      title: host || label || "Site",
      site: {
        domain: host,
        url: isWebURL(url) ? url : "",
        accounts: [account],
      },
    }),
  });
  return res?.id;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "status") {
        try {
          const st = await lpFetchStatus();
          sendResponse({ ok: true, status: st });
        } catch (e) {
          sendResponse({ ok: false, offline: true, error: e.message || "LocalPass offline" });
        }
        return;
      }

      if (msg.type === "unlock") {
        try {
          const res = await lpUnlock(msg.password);
          await updateActiveTabBadge();
          sendResponse({ ok: true, res });
        } catch (e) {
          sendResponse({ ok: false, error: e.message || "Senha incorreta" });
        }
        return;
      }

      if (msg.type === "badgeCheck") {
        const tabId = sender?.tab?.id;
        const url = msg.url || sender?.tab?.url;
        if (tabId && url) {
          const count = await checkAndSetBadgeForUrl(tabId, url);
          sendResponse({ ok: true, count });
        } else {
          await updateActiveTabBadge();
          sendResponse({ ok: true });
        }
        return;
      }

      if (msg.type === "clearBadge") {
        const tabId = sender?.tab?.id;
        if (tabId) {
          await clearBadge(tabId);
        } else {
          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
          if (tab?.id) await clearBadge(tab.id);
        }
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "match") {
        let st = null;
        try {
          st = await lpFetchStatus();
        } catch (e) {
          sendResponse({ ok: false, offline: true, error: "LocalPass offline" });
          return;
        }

        if (!st?.unlocked) {
          sendResponse({ ok: false, locked: true, error: "Cofre bloqueado" });
          return;
        }

        const q = new URLSearchParams({ url: msg.url });
        let creds = [];
        try {
          creds = await lpApi(`/api/extension/match?${q}`);
        } catch (e) {
          const errMsg = String(e?.message || "");
          if (errMsg.includes("401") || errMsg.includes("bloqueado") || errMsg.includes("autorizado") || errMsg.includes("conectada")) {
            sendResponse({ ok: false, locked: true, error: "Cofre bloqueado na extensão" });
            return;
          }
          sendResponse({ ok: false, error: errMsg });
          return;
        }
        const count = Array.isArray(creds) ? creds.length : 0;
        if (sender?.tab?.id) {
          await setBadge(sender.tab.id, count);
        }
        sendResponse({ ok: true, creds: creds || [], count, unlocked: true });
        return;
      }

      if (msg.type === "totp") {
        const q = new URLSearchParams({
          itemId: msg.itemId,
          accountIndex: String(msg.accountIndex ?? 0),
        });
        const data = await lpApi(`/api/extension/totp?${q}`);
        sendResponse({ ok: true, code: data.code });
        return;
      }

      if (msg.type === "setPendingLogin") {
        const tabId = sender?.tab?.id;
        if (tabId && msg.cred) {
          pendingLogins.set(tabId, { ...msg.cred, timestamp: Date.now() });
        }
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "getPendingLogin") {
        const tabId = sender?.tab?.id;
        const pending = tabId ? pendingLogins.get(tabId) : null;
        if (pending && Date.now() - pending.timestamp < 60000) {
          sendResponse({ ok: true, pending });
        } else {
          if (tabId) pendingLogins.delete(tabId);
          sendResponse({ ok: true, pending: null });
        }
        return;
      }

      if (msg.type === "clearPendingLogin") {
        const tabId = sender?.tab?.id;
        if (tabId) pendingLogins.delete(tabId);
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "checkCredentialExists") {
        let st = null;
        try {
          st = await lpFetchStatus();
        } catch (e) {
          sendResponse({ ok: false, offline: true, error: "LocalPass offline" });
          return;
        }

        if (!st?.unlocked) {
          sendResponse({ ok: true, locked: true });
          return;
        }

        const q = new URLSearchParams({ url: msg.url });
        let creds = [];
        try {
          creds = await lpApi(`/api/extension/match?${q}`);
        } catch (_) {
          creds = [];
        }

        const user = (msg.username || "").trim().toLowerCase();
        const pass = String(msg.password || "");

        let exists = false;
        let samePassword = false;

        if (Array.isArray(creds)) {
          for (const c of creds) {
            const cUser = (c.username || "").trim().toLowerCase();
            const cPass = String(c.password || "");
            if (user && cUser === user) {
              exists = true;
              if (cPass === pass) {
                samePassword = true;
                break;
              }
            } else if (!user && !cUser) {
              if (cPass === pass) {
                exists = true;
                samePassword = true;
                break;
              }
            }
          }
        }

        sendResponse({
          ok: true,
          locked: false,
          exists,
          samePassword,
          credsCount: Array.isArray(creds) ? creds.length : 0,
        });
        return;
      }

      if (msg.type === "openActionPopup") {
        (async () => {
          try {
            if (chrome.action?.openPopup) {
              await chrome.action.openPopup();
              sendResponse({ ok: true });
              return;
            }
          } catch (_) {}
          try {
            const cfg = await lpGetConfig();
            const targetBase = cfg.baseUrl || DEFAULT_BASE;
            const tabs = await chrome.tabs.query({ url: `${targetBase}/*` });
            if (tabs && tabs.length > 0 && tabs[0]?.id) {
              await chrome.tabs.update(tabs[0].id, { active: true });
              if (tabs[0].windowId) {
                await chrome.windows.update(tabs[0].windowId, { focused: true });
              }
            } else {
              await chrome.tabs.create({ url: targetBase });
            }
            sendResponse({ ok: true, tabOpened: true });
          } catch (err) {
            sendResponse({ ok: false, error: String(err?.message || err) });
          }
        })();
        return true;
      }

      if (msg.type === "saveCredential") {
        let st = null;
        try {
          st = await lpFetchStatus();
        } catch (e) {
          sendResponse({ ok: false, offline: true, error: "LocalPass offline" });
          return;
        }

        if (!st?.unlocked) {
          sendResponse({ ok: false, locked: true, error: "Cofre bloqueado" });
          return;
        }

        let itemId = null;
        try {
          const data = await lpApi("/api/extension/save", {
            method: "POST",
            body: JSON.stringify({
              url: msg.url,
              domain: msg.domain,
              username: msg.username,
              password: msg.password,
              label: msg.label,
            }),
          });
          itemId = data.itemId;
        } catch (err) {
          // Se o servidor retornar 404 (ex: processo antigo sem /api/extension/save), faz fallback transparente para /api/items
          if (String(err?.message || "").includes("404")) {
            itemId = await saveViaItemsApi({
              url: msg.url,
              domain: msg.domain,
              username: msg.username,
              password: msg.password,
              label: msg.label,
            });
          } else {
            throw err;
          }
        }

        if (sender?.tab?.id) {
          pendingLogins.delete(sender.tab.id);
          await checkAndSetBadgeForUrl(sender.tab.id, msg.url);
        }
        sendResponse({ ok: true, itemId });
        return;
      }

      sendResponse({ ok: false, error: "unknown message type" });
    } catch (e) {
      sendResponse({ ok: false, error: e.message });
    }
  })();
  return true;
});
