const $ = (id) => document.getElementById(id);

let detailCred = null;
let detailTotpTimer = null;
let passVisible = false;

function showView(name) {
  closeDetailModal();
  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  $(`view-${name}`).classList.remove("hidden");
}

function typeLabel(t) {
  return ExtI18n.t(`type.${t}`) || t;
}

async function activeTabUrl() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.url || "";
}

async function fillOnPage(cred) {
  const url = await activeTabUrl();
  if (!isWebURL(url)) {
    throw new Error(ExtI18n.t("err.open_http"));
  }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  try {
    await chrome.tabs.sendMessage(tab.id, { type: "fillCredential", cred });
  } catch {
    throw new Error(ExtI18n.t("err.reload_page"));
  }
}

async function copyCode(itemId, accountIndex = 0) {
  const q = new URLSearchParams({ itemId, accountIndex: String(accountIndex) });
  const data = await lpApi(`/api/extension/totp?${q}`);
  await navigator.clipboard.writeText(data.code);
  return data.code;
}

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function closeDetailModal() {
  clearInterval(detailTotpTimer);
  detailTotpTimer = null;
  detailCred = null;
  passVisible = false;
  $("modal-detail").classList.add("hidden");
}

async function fetchTotpCode(itemId, accountIndex) {
  const q = new URLSearchParams({ itemId, accountIndex: String(accountIndex) });
  const data = await lpApi(`/api/extension/totp?${q}`);
  return data.code;
}

async function openCredDetail(cred) {
  detailCred = cred;
  passVisible = false;
  $("detail-title").textContent = cred.label || cred.username || ExtI18n.t("detail.title");
  $("detail-user").textContent = cred.username || "—";
  $("detail-pass").textContent = cred.password ? "••••••••" : "—";
  $("toggle-pass").textContent = ExtI18n.t("detail.show");
  $("detail-fill").classList.toggle("hidden", !cred.password);
  const hasTotp = Boolean(cred.hasTotp);
  $("detail-totp-block").classList.toggle("hidden", !hasTotp);
  $("modal-detail").classList.remove("hidden");

  if (hasTotp) {
    const tick = async () => {
      try {
        $("detail-totp").textContent = await fetchTotpCode(cred.itemId, cred.accountIndex);
      } catch {
        $("detail-totp").textContent = "—";
      }
    };
    await tick();
    clearInterval(detailTotpTimer);
    detailTotpTimer = setInterval(tick, 1000);
  }
}

$("toggle-pass").onclick = () => {
  if (!detailCred?.password) return;
  passVisible = !passVisible;
  $("detail-pass").textContent = passVisible ? detailCred.password : "••••••••";
  $("toggle-pass").textContent = passVisible ? ExtI18n.t("detail.hide") : ExtI18n.t("detail.show");
};

$("modal-detail").querySelectorAll(".btn-copy").forEach((btn) => {
  btn.onclick = async () => {
    const kind = btn.getAttribute("data-copy");
    if (kind === "user" && detailCred?.username) await navigator.clipboard.writeText(detailCred.username);
    if (kind === "pass" && detailCred?.password) await navigator.clipboard.writeText(detailCred.password);
    if (kind === "totp" && detailCred?.hasTotp) await copyCode(detailCred.itemId, detailCred.accountIndex);
  };
});

$("detail-close").onclick = closeDetailModal;
$("detail-fill").onclick = () => {
  if (!detailCred) return;
  fillOnPage(detailCred).then(() => window.close()).catch((err) => alert(err.message));
};

function renderCredRow(cred, ul, pinned = false) {
  const li = document.createElement("li");
  if (pinned) li.classList.add("pin-card");
  const title = cred.label || cred.username || "Login";
  const hasFill = Boolean(cred.password);
  li.innerHTML = `
    <div class="item-title">${escapeHtml(title)}</div>
    <div class="item-meta">${escapeHtml(cred.username || "")}${cred.hasTotp ? " · 2FA" : ""}${pinned ? " · " + escapeHtml(ExtI18n.t("main.tab_matching")) : ""}</div>
    <div class="btn-row">
      <button type="button" class="btn secondary btn-view">${escapeHtml(ExtI18n.t("main.btn_view"))}</button>
      ${hasFill ? `<button type="button" class="btn secondary btn-fill">${escapeHtml(ExtI18n.t("main.btn_fill"))}</button>` : ""}
      ${cred.hasTotp ? `<button type="button" class="btn secondary btn-totp">${escapeHtml(ExtI18n.t("main.btn_copy_2fa"))}</button>` : ""}
    </div>
  `;
  li.querySelector(".btn-view").onclick = (e) => {
    e.stopPropagation();
    openCredDetail(cred);
  };
  li.querySelector(".btn-fill")?.addEventListener("click", (e) => {
    e.stopPropagation();
    fillOnPage(cred).then(() => window.close()).catch((err) => alert(err.message));
  });
  li.querySelector(".btn-totp")?.addEventListener("click", (e) => {
    e.stopPropagation();
    copyCode(cred.itemId, cred.accountIndex);
  });
  ul.appendChild(li);
}

function appendListHeader(ul, text) {
  const h = document.createElement("li");
  h.className = "list-header";
  h.innerHTML = `<div class="item-meta">${escapeHtml(text)}</div>`;
  ul.appendChild(h);
}

async function fetchSiteCreds() {
  const url = await activeTabUrl();
  if (!isWebURL(url)) return [];
  try {
    const q = new URLSearchParams({ url });
    const res = await lpApi(`/api/extension/match?${q}`);
    return Array.isArray(res) ? res : [];
  } catch {
    return [];
  }
}

function itemRelevantForTab(item, host, pinnedItemIds) {
  if (!host) return false;
  if (pinnedItemIds.has(item.id)) return true;
  if (item.type !== "site" && item.type !== "password" && item.type !== "totp") return false;
  const title = (item.title || "").toLowerCase();
  return title.includes(host) || host.includes(title);
}

function sortItemsForTab(items, host, pinnedItemIds) {
  return [...items].sort((a, b) => {
    const ar = itemRelevantForTab(a, host, pinnedItemIds) ? 0 : 1;
    const br = itemRelevantForTab(b, host, pinnedItemIds) ? 0 : 1;
    if (ar !== br) return ar - br;
    const loginA = a.type === "site" || a.type === "password" || a.type === "totp" ? 0 : 1;
    const loginB = b.type === "site" || b.type === "password" || b.type === "totp" ? 0 : 1;
    return loginA - loginB;
  });
}

async function findSiteForHost(host) {
  const items = await lpApi("/api/items");
  for (const sum of items) {
    if (sum.type !== "site") continue;
    const full = await lpApi(`/api/items/${sum.id}`);
    const d = full.site?.domain || hostFromURL(full.site?.url || "");
    if (d === host) return full;
  }
  return null;
}

async function saveNewLogin({ label, username, password, totp }) {
  const url = await activeTabUrl();
  const host = hostFromURL(url);
  if (!host && !label) throw new Error(ExtI18n.t("new.error_missing"));

  const account = {
    label: label || host || "Login",
    username: username || "",
    password: password || "",
    totp: (totp || "").trim(),
    notes: "",
  };

  const existing = host ? await findSiteForHost(host) : null;
  if (existing) {
    existing.site.accounts.push(account);
    await lpApi(`/api/items/${existing.id}`, {
      method: "PUT",
      body: JSON.stringify(existing),
    });
    return;
  }

  await lpApi("/api/items", {
    method: "POST",
    body: JSON.stringify({
      type: "site",
      title: host || label,
      site: {
        domain: host,
        url: isWebURL(url) ? url : "",
        accounts: [account],
      },
    }),
  });
}

async function loadVaultList(searchQ = "") {
  $("list-error").classList.add("hidden");
  const tabUrl = await activeTabUrl();
  const host = hostFromURL(tabUrl);

  const hint = $("tab-hint");
  if (!isWebURL(tabUrl)) {
    hint.textContent = ExtI18n.t("err.open_http");
    hint.classList.remove("hidden");
  } else if (host) {
    hint.textContent = `${host}`;
    hint.classList.remove("hidden");
  } else {
    hint.classList.add("hidden");
  }

  let items = [];
  let creds = [];
  try {
    const [rawItems, rawCreds] = await Promise.all([
      lpApi("/api/items" + (searchQ ? `?q=${encodeURIComponent(searchQ)}` : "")),
      fetchSiteCreds(),
    ]);
    items = Array.isArray(rawItems) ? rawItems : [];
    creds = Array.isArray(rawCreds) ? rawCreds : [];
  } catch (e) {
    $("list-error").textContent = e.message || ExtI18n.t("main.load_error");
    $("list-error").classList.remove("hidden");
    return;
  }

  const pinnedItemIds = new Set(creds.map((c) => c.itemId));
  const ul = $("list-all");
  ul.innerHTML = "";

  if (creds.length > 0) {
    appendListHeader(ul, ExtI18n.t("main.tab_matching"));
    creds.forEach((c) => renderCredRow(c, ul, true));
    appendListHeader(ul, ExtI18n.t("main.vault_header"));
  }

  const rest = items.filter((it) => {
    if (it.type === "site" && pinnedItemIds.has(it.id) && creds.length > 0) return false;
    if (it.type === "password" && pinnedItemIds.has(it.id)) return false;
    return true;
  });

  const sorted = sortItemsForTab(rest, host, pinnedItemIds);
  $("list-empty").classList.toggle("hidden", creds.length > 0 || sorted.length > 0);

  for (const it of sorted) {
    const li = document.createElement("li");
    li.classList.add("item-click");
    let meta = it.type === "site" ? ExtI18n.t("type.site") : typeLabel(it.type);
    if (it.hasTotp) meta += " · 2FA";
    li.innerHTML = `
      <div class="item-title">${escapeHtml(it.title)}</div>
      <div class="item-meta">${meta}</div>
    `;
    li.onclick = () => openItem(it);
    ul.appendChild(li);
  }
}

async function openItem(summary) {
  if (summary.type === "note") {
    const item = await lpApi(`/api/items/${summary.id}`);
    if (item?.note?.body) await navigator.clipboard.writeText(item.note.body);
    return;
  }
  if (summary.type === "totp") {
    const item = await lpApi(`/api/items/${summary.id}`);
    openCredDetail({
      itemId: summary.id,
      accountIndex: 0,
      label: summary.title,
      username: "",
      password: "",
      hasTotp: true,
    });
    return;
  }
  if (summary.type === "password") {
    const item = await lpApi(`/api/items/${summary.id}`);
    const p = item?.password;
    if (!p) return;
    openCredDetail({
      itemId: summary.id,
      accountIndex: 0,
      label: summary.title,
      username: p.username,
      password: p.password,
      hasTotp: false,
    });
    return;
  }
  if (summary.type === "site") {
    const item = await lpApi(`/api/items/${summary.id}`);
    const site = item?.site;
    if (!site?.accounts?.length) return;
    const ul = $("list-all");
    ul.innerHTML = "";
    const back = document.createElement("li");
    back.className = "item-click";
    back.innerHTML = `<div class="item-meta">${escapeHtml(ExtI18n.t("main.back"))}</div>`;
    back.onclick = () => loadVaultList($("search").value.trim());
    ul.appendChild(back);
    site.accounts.forEach((acc, i) => {
      renderCredRow(
        {
          itemId: summary.id,
          accountIndex: i,
          label: acc.label || summary.title,
          username: acc.username,
          password: acc.password,
          hasTotp: Boolean(String(acc.totp || "").trim()),
        },
        ul
      );
    });
  }
}

async function refreshMain() {
  showView("main");
  await loadVaultList($("search").value.trim());
}

async function init() {
  try {
    const pub = await lpFetchStatus();
    if (!pub.exists) {
      showView("offline");
      $("offline-msg").textContent = ExtI18n.t("offline.hint");
      return;
    }
    const authed = await lpCheckAuthed();
    if (authed) {
      await refreshMain();
      return;
    }
    showView("locked");
  } catch (e) {
    showView("offline");
    if (e?.message && !e.message.includes("offline")) {
      $("offline-msg").textContent = `${e.message}`;
    }
  }
}

$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("unlock-error").classList.add("hidden");
  try {
    await lpUnlock($("master-pw").value);
    $("master-pw").value = "";
    await refreshMain();
  } catch (err) {
    $("unlock-error").textContent = err.message || ExtI18n.t("locked.failed");
    $("unlock-error").classList.remove("hidden");
  }
});

$("lock-btn").onclick = async () => {
  try {
    await lpApi("/api/vault/lock", { method: "POST" });
  } catch (_) {}
  await chrome.storage.local.remove("token");
  chrome.runtime.sendMessage({ type: "clearBadge" }).catch(() => {});
  showView("locked");
};

$("new-login-btn").onclick = async () => {
  const url = await activeTabUrl();
  const host = hostFromURL(url);
  $("new-label").value = host ? "" : "";
  $("new-username").value = "";
  $("new-password").value = "";
  $("new-totp").value = "";
  $("new-error").classList.add("hidden");
  $("new-url-hint").textContent = isWebURL(url)
    ? `${host}`
    : "";
  showView("new");
};

$("new-cancel").onclick = () => refreshMain();

$("new-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("new-error").classList.add("hidden");
  try {
    await saveNewLogin({
      label: $("new-label").value.trim(),
      username: $("new-username").value,
      password: $("new-password").value,
      totp: $("new-totp").value,
    });
    const curUrl = await activeTabUrl();
    chrome.runtime.sendMessage({ type: "badgeCheck", url: curUrl }).catch(() => {});
    await refreshMain();
  } catch (err) {
    $("new-error").textContent = err.message || ExtI18n.t("new.error_save");
    $("new-error").classList.remove("hidden");
  }
});

$("search").addEventListener("input", () => loadVaultList($("search").value.trim()));
$("retry-btn").onclick = () => init();

const langSelect = $("popup-lang-select");
if (langSelect) {
  langSelect.addEventListener("change", (e) => {
    ExtI18n.setLang(e.target.value);
  });
}

ExtI18n.onLanguageChange((_eff, stored) => {
  if (langSelect) {
    langSelect.value = stored || "auto";
  }
  if (!$("view-main").classList.contains("hidden")) {
    loadVaultList($("search").value.trim());
  } else if (!$("view-offline").classList.contains("hidden")) {
    $("offline-msg").innerHTML = ExtI18n.t("offline.msg");
  }
});

ExtI18n.init((_eff, stored) => {
  if (langSelect) {
    langSelect.value = stored || "auto";
  }
  init();
});
