const $ = (id) => document.getElementById(id);

let detailCred = null;
let detailTotpTimer = null;
let passVisible = false;
let editingItem = null;

function showView(name) {
  closeDetailModal();
  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  $(`view-${name}`).classList.remove("hidden");
  try {
    if (window.ExtI18n?.apply) ExtI18n.apply();
  } catch (_) {}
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

function escapeAttr(s) {
  return escapeHtml(s).replace(/"/g, "&quot;");
}

function cleanTotpSecret(raw) {
  if (!raw) return "";
  raw = String(raw).trim();
  if (raw.toLowerCase().startsWith("otpauth://")) {
    try {
      const u = new URL(raw);
      const s = u.searchParams.get("secret");
      if (s) raw = s;
    } catch (_) {
      const m = raw.match(/[?&]secret=([A-Za-z0-9]+)/i);
      if (m && m[1]) raw = m[1];
    }
  }
  return raw.replace(/[\s-]+/g, "").toUpperCase();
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
  const noTotpBlock = $("detail-no-totp-block");
  if (noTotpBlock) noTotpBlock.classList.toggle("hidden", hasTotp);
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

const detailEditBtn = $("detail-edit");
if (detailEditBtn) {
  detailEditBtn.onclick = () => {
    if (!detailCred) return;
    const { itemId, accountIndex } = detailCred;
    closeDetailModal();
    openSiteEdit(itemId, accountIndex, false);
  };
}

const detailAddTotpBtn = $("detail-add-totp");
if (detailAddTotpBtn) {
  detailAddTotpBtn.onclick = () => {
    if (!detailCred) return;
    const { itemId, accountIndex } = detailCred;
    closeDetailModal();
    openSiteEdit(itemId, accountIndex, true);
  };
}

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
      <button type="button" class="btn secondary btn-edit">${escapeHtml(ExtI18n.t("main.btn_edit"))}</button>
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
  li.querySelector(".btn-edit").onclick = (e) => {
    e.stopPropagation();
    openSiteEdit(cred.itemId, cred.accountIndex, false);
  };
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
    const accounts = Array.isArray(site?.accounts) ? site.accounts : [];
    const ul = $("list-all");
    ul.innerHTML = "";

    const header = document.createElement("li");
    header.className = "site-view-card";
    header.innerHTML = `
      <div class="site-header-nav">
        <button type="button" class="btn-link" id="site-back-btn">${escapeHtml(ExtI18n.t("main.back"))}</button>
      </div>
      <div class="site-header-info">
        <div class="item-title">${escapeHtml(item.title || site?.domain || "Site")}</div>
        <div class="item-meta">${escapeHtml(site?.domain || "")}${site?.url ? " · " + escapeHtml(site.url) : ""}</div>
      </div>
      <div class="btn-row">
        <button type="button" class="btn secondary btn-sm" id="site-edit-btn">${escapeHtml(ExtI18n.t("main.btn_edit_site"))}</button>
        <button type="button" class="btn secondary btn-sm" id="site-add-acc-btn">${escapeHtml(ExtI18n.t("main.add_account"))}</button>
      </div>
    `;
    ul.appendChild(header);

    header.querySelector("#site-back-btn").onclick = () => loadVaultList($("search").value.trim());
    header.querySelector("#site-edit-btn").onclick = () => openSiteEdit(item.id, 0, false);
    header.querySelector("#site-add-acc-btn").onclick = () => openSiteEdit(item.id, accounts.length, false, true);

    accounts.forEach((acc, i) => {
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
    return;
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
      totp: cleanTotpSecret($("new-totp").value),
    });
    const curUrl = await activeTabUrl();
    chrome.runtime.sendMessage({ type: "badgeCheck", url: curUrl }).catch(() => {});
    await refreshMain();
  } catch (err) {
    $("new-error").textContent = err.message || ExtI18n.t("new.error_save");
    $("new-error").classList.remove("hidden");
  }
});

async function openSiteEdit(itemId, focusAccountIndex = 0, focusTotp = false, addAccount = false) {
  closeDetailModal();
  $("edit-site-error").classList.add("hidden");
  try {
    const item = await lpApi(`/api/items/${itemId}`);
    editingItem = item;

    let domain = "";
    let url = "";
    let accounts = [];

    if (item.type === "site" && item.site) {
      domain = item.site.domain || "";
      url = item.site.url || "";
      accounts = Array.isArray(item.site.accounts) ? item.site.accounts.map((a) => ({ ...a })) : [];
    } else if (item.type === "password" && item.password) {
      url = item.password.url || "";
      domain = hostFromURL(url);
      accounts = [
        {
          label: item.title || "Login",
          username: item.password.username || "",
          password: item.password.password || "",
          totp: "",
          notes: item.password.notes || "",
        },
      ];
    } else {
      domain = "";
      url = "";
      accounts = [
        {
          label: item.title || "Login",
          username: "",
          password: "",
          totp: item.totp?.secret || "",
          notes: "",
        },
      ];
    }

    if (addAccount || accounts.length === 0) {
      accounts.push({
        label: "",
        username: "",
        password: "",
        totp: "",
        notes: "",
      });
      focusAccountIndex = accounts.length - 1;
    }

    $("edit-site-title").value = item.title || domain || "";
    $("edit-site-domain").value = domain;
    $("edit-site-url").value = url;

    renderEditAccounts(accounts);
    showView("edit-site");

    setTimeout(() => {
      const cards = document.querySelectorAll(".edit-acc-card");
      const targetCard = cards[focusAccountIndex] || cards[0];
      if (targetCard) {
        if (focusTotp) {
          const totpInput = targetCard.querySelector(".acc-totp");
          if (totpInput) {
            totpInput.focus();
            totpInput.scrollIntoView({ behavior: "smooth", block: "center" });
            return;
          }
        }
        targetCard.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }, 80);
  } catch (err) {
    alert(err.message || ExtI18n.t("edit.error_save"));
  }
}

function renderEditAccounts(accounts) {
  const container = $("edit-site-accounts-container");
  container.innerHTML = "";

  accounts.forEach((acc, i) => {
    const card = document.createElement("div");
    card.className = "edit-acc-card";
    card.dataset.index = String(i);

    const hasMultiple = accounts.length > 1;

    card.innerHTML = `
      <div class="edit-acc-top">
        <span class="edit-acc-badge">${escapeHtml(ExtI18n.t("edit.account_n", i + 1))}</span>
        ${hasMultiple ? `<button type="button" class="btn-link-danger btn-remove-acc" data-index="${i}">${escapeHtml(ExtI18n.t("edit.remove_account"))}</button>` : ""}
      </div>

      <label>${escapeHtml(ExtI18n.t("edit.acc_label"))}</label>
      <input type="text" class="acc-label" value="${escapeAttr(acc.label || "")}" placeholder="${escapeAttr(ExtI18n.t("edit.acc_label_placeholder"))}" />

      <label>${escapeHtml(ExtI18n.t("edit.username"))}</label>
      <input type="text" class="acc-username" value="${escapeAttr(acc.username || "")}" autocomplete="off" />

      <label>${escapeHtml(ExtI18n.t("edit.password"))}</label>
      <div class="input-with-action">
        <input type="password" class="acc-password" value="${escapeAttr(acc.password || "")}" autocomplete="new-password" />
        <button type="button" class="btn secondary btn-sm btn-acc-toggle-pw">${escapeHtml(ExtI18n.t("edit.show_pass"))}</button>
      </div>

      <label>${escapeHtml(ExtI18n.t("edit.totp"))}</label>
      <input type="text" class="acc-totp" value="${escapeAttr(acc.totp || "")}" placeholder="${escapeAttr(ExtI18n.t("edit.totp_placeholder"))}" autocomplete="off" />
      <span class="totp-hint">${escapeHtml(ExtI18n.t("edit.totp_hint"))}</span>
    `;

    const pwInput = card.querySelector(".acc-password");
    const toggleBtn = card.querySelector(".btn-acc-toggle-pw");
    toggleBtn.onclick = () => {
      const isPass = pwInput.type === "password";
      pwInput.type = isPass ? "text" : "password";
      toggleBtn.textContent = isPass ? ExtI18n.t("edit.hide_pass") : ExtI18n.t("edit.show_pass");
    };

    const totpInput = card.querySelector(".acc-totp");
    totpInput.addEventListener("blur", () => {
      totpInput.value = cleanTotpSecret(totpInput.value);
    });

    container.appendChild(card);
  });

  container.querySelectorAll(".btn-remove-acc").forEach((btn) => {
    btn.onclick = () => {
      const idx = parseInt(btn.dataset.index, 10);
      const accs = collectEditAccountsFromDOM();
      accs.splice(idx, 1);
      renderEditAccounts(accs);
    };
  });
}

function collectEditAccountsFromDOM() {
  return [...document.querySelectorAll(".edit-acc-card")].map((card) => ({
    label: card.querySelector(".acc-label")?.value.trim() || "",
    username: card.querySelector(".acc-username")?.value.trim() || "",
    password: card.querySelector(".acc-password")?.value || "",
    totp: cleanTotpSecret(card.querySelector(".acc-totp")?.value || ""),
    notes: "",
  }));
}

const editSiteAddAccBtn = $("edit-site-add-acc-btn");
if (editSiteAddAccBtn) {
  editSiteAddAccBtn.onclick = () => {
    const current = collectEditAccountsFromDOM();
    current.push({
      label: "",
      username: "",
      password: "",
      totp: "",
      notes: "",
    });
    renderEditAccounts(current);
    setTimeout(() => {
      const cards = document.querySelectorAll(".edit-acc-card");
      const last = cards[cards.length - 1];
      if (last) {
        last.scrollIntoView({ behavior: "smooth", block: "center" });
        last.querySelector(".acc-label")?.focus();
      }
    }, 50);
  };
}

const editSiteCancelBtn = $("edit-site-cancel");
if (editSiteCancelBtn) {
  editSiteCancelBtn.onclick = () => refreshMain();
}

const editSiteForm = $("edit-site-form");
if (editSiteForm) {
  editSiteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    $("edit-site-error").classList.add("hidden");

    if (!editingItem) return;

    const title = $("edit-site-title").value.trim();
    const domain = $("edit-site-domain").value.trim();
    const url = $("edit-site-url").value.trim();

    if (!title && !domain) {
      $("edit-site-error").textContent = ExtI18n.t("edit.error_missing");
      $("edit-site-error").classList.remove("hidden");
      return;
    }

    const accounts = collectEditAccountsFromDOM();
    if (accounts.length === 0) {
      accounts.push({
        label: title || domain || "Login",
        username: "",
        password: "",
        totp: "",
        notes: "",
      });
    }

    const payload = {
      id: editingItem.id,
      type: "site",
      title: title || domain,
      site: {
        domain: domain || hostFromURL(url),
        url: url,
        notes: editingItem.site?.notes || "",
        accounts: accounts,
      },
    };

    try {
      await lpApi(`/api/items/${editingItem.id}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });

      const curUrl = await activeTabUrl();
      chrome.runtime.sendMessage({ type: "badgeCheck", url: curUrl }).catch(() => {});

      await refreshMain();
    } catch (err) {
      $("edit-site-error").textContent = err.message || ExtI18n.t("edit.error_save");
      $("edit-site-error").classList.remove("hidden");
    }
  });
}

const editSiteDeleteBtn = $("edit-site-delete");
if (editSiteDeleteBtn) {
  editSiteDeleteBtn.onclick = async () => {
    if (!editingItem?.id) return;
    if (!confirm(ExtI18n.t("edit.delete_confirm"))) return;
    try {
      await lpApi(`/api/items/${editingItem.id}`, { method: "DELETE" });
      const curUrl = await activeTabUrl();
      chrome.runtime.sendMessage({ type: "badgeCheck", url: curUrl }).catch(() => {});
      await refreshMain();
    } catch (err) {
      $("edit-site-error").textContent = err.message || ExtI18n.t("edit.error_save");
      $("edit-site-error").classList.remove("hidden");
    }
  };
}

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
