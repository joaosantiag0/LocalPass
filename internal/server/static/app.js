/**
 * LocalPass — Modern, Secure Local Password Manager
 * Client Application Logic
 */

const API = "";
let token = "";
let stepUpToken = "";
let stepUpExpires = 0;
let items = [];
let selectedId = null;
let currentFilter = "all";
let editMode = false;
let editingItem = null;
let targetPasswordInput = null;
let totpInterval = null;

const $ = (id) => document.getElementById(id);

// ========================================================
// API CLIENT
// ========================================================
async function api(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const isMutation = method !== "GET" && method !== "HEAD";
  const headers = {
    "Content-Type": "application/json",
    "X-LocalPass-Client": "dashboard",
    ...(opts.headers || {}),
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  // Qualquer mutação envia o step-up; rotas que não exigem simplesmente o
  // ignoram. Se o servidor exigir e o token estiver vencido, pede a senha e
  // tenta de novo uma vez.
  if (isMutation && stepUpToken && stepUpExpires > Date.now()) {
    headers["X-LocalPass-Step-Up"] = stepUpToken;
  }
  const res = await fetch(API + path, { ...opts, headers, cache: "no-store" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const isAuthCall =
      path === "/api/vault/unlock" || path === "/api/vault/create" || path === "/api/vault/stepup";
    if (res.status === 401 && token && !isAuthCall) {
      token = "";
      resetStepUp();
      showAuth(false);
    }
    const err = new Error(data.error || res.statusText);
    err.status = res.status;
    if (
      res.status === 403 &&
      isMutation &&
      token &&
      path !== "/api/vault/stepup" &&
      !opts._stepUpRetry &&
      /step-up/i.test(err.message)
    ) {
      resetStepUp();
      const ok = await ensureStepUp();
      if (ok) {
        return api(path, { ...opts, _stepUpRetry: true });
      }
    }
    throw err;
  }
  return data;
}

function resetStepUp() {
  stepUpToken = "";
  stepUpExpires = 0;
}

// ========================================================
// TOAST NOTIFICATIONS
// ========================================================
function showToast(message, type = "info") {
  const container = $("toast-container");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;

  const iconMap = {
    success: "✓",
    error: "✕",
    info: "ℹ"
  };

  toast.innerHTML = `
    <span class="toast-icon">${iconMap[type] || "ℹ"}</span>
    <span class="toast-message">${escapeHtml(message)}</span>
  `;

  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(10px)";
    toast.style.transition = "all 0.2s ease";
    setTimeout(() => toast.remove(), 200);
  }, 3200);
}

// ========================================================
// CLIPBOARD HELPER
// ========================================================
async function copyToClipboard(text, label = "Item") {
  if (!text) {
    showToast(I18n.t("toast.nothing_to_copy"), "info");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(I18n.t("toast.copied", label), "success");
  } catch (err) {
    showToast(I18n.t("toast.copy_failed"), "error");
  }
}

// ========================================================
// CONFIRMATION MODAL
// ========================================================
let confirmResolver = null;

function showConfirm(title, message, okText, isDanger = true) {
  return new Promise((resolve) => {
    confirmResolver = resolve;
    $("confirm-modal-title").textContent = title || I18n.t("confirm.default_title");
    $("confirm-modal-message").textContent = message;
    const okBtn = $("confirm-modal-ok");
    okBtn.textContent = okText || I18n.t("confirm.confirm");
    okBtn.className = isDanger ? "btn btn-danger" : "btn btn-primary";
    $("confirm-modal").classList.remove("hidden");
  });
}

function closeConfirm(result = false) {
  $("confirm-modal").classList.add("hidden");
  // Não deixar o conteúdo (ex.: código de pareamento) residente no DOM oculto.
  $("confirm-modal-message").textContent = "";
  if (confirmResolver) {
    confirmResolver(result);
    confirmResolver = null;
  }
}

$("confirm-modal-ok").addEventListener("click", () => closeConfirm(true));
$("confirm-modal-cancel").addEventListener("click", () => closeConfirm(false));
$("confirm-modal-cancel-icon").addEventListener("click", () => closeConfirm(false));

// ========================================================
// STEP-UP (reautenticação para PUT/DELETE)
// ========================================================
let stepUpResolver = null;

// Fecha o modal de step-up e resolve a promise pendente. Usado também pelo
// lock/showAuth para não deixar o modal (nem a senha digitada) no DOM oculto.
function closeStepUp(result = false) {
  const modal = $("stepup-modal");
  const input = $("stepup-password");
  const errorEl = $("stepup-error");
  if (modal) modal.classList.add("hidden");
  if (input) {
    input.value = "";
    input.type = "password";
    input.onkeydown = null;
  }
  if (errorEl) errorEl.classList.add("hidden");
  if ($("stepup-ok")) {
    $("stepup-ok").disabled = false;
    $("stepup-ok").onclick = null;
  }
  if ($("stepup-cancel")) $("stepup-cancel").onclick = null;
  if ($("stepup-cancel-icon")) $("stepup-cancel-icon").onclick = null;
  if (stepUpResolver) {
    const resolve = stepUpResolver;
    stepUpResolver = null;
    resolve(result);
  }
}

function requestStepUp() {
  return new Promise((resolve) => {
    closeStepUp(false);
    stepUpResolver = resolve;
    const modal = $("stepup-modal");
    const input = $("stepup-password");
    const errorEl = $("stepup-error");
    input.value = "";
    errorEl.classList.add("hidden");
    modal.classList.remove("hidden");
    setTimeout(() => input.focus(), 50);

    const submit = async () => {
      const pw = input.value;
      if (!pw) {
        errorEl.textContent = I18n.t("stepup.required");
        errorEl.classList.remove("hidden");
        return;
      }
      $("stepup-ok").disabled = true;
      try {
        const res = await api("/api/vault/stepup", {
          method: "POST",
          body: JSON.stringify({ password: pw }),
        });
        stepUpToken = res.stepUpToken;
        stepUpExpires = Date.parse(res.expiresAt) || (Date.now() + 5 * 60 * 1000);
        closeStepUp(true);
      } catch (err) {
        errorEl.textContent = err.message || I18n.t("stepup.failed");
        errorEl.classList.remove("hidden");
        input.value = "";
        input.focus();
      } finally {
        $("stepup-ok").disabled = false;
      }
    };

    $("stepup-ok").onclick = submit;
    $("stepup-cancel").onclick = () => closeStepUp(false);
    $("stepup-cancel-icon").onclick = () => closeStepUp(false);
    input.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submit();
      }
    };
  });
}

async function ensureStepUp() {
  if (stepUpToken && stepUpExpires > Date.now()) return true;
  return requestStepUp();
}

// ========================================================
// AUTHENTICATION & INITIALIZATION
// ========================================================
let isCreateMode = false;

function showAuth(create) {
  isCreateMode = create;
  $("auth-screen").classList.remove("hidden");
  $("main-screen").classList.add("hidden");

  // Não deixar segredo/edit form/lista residentes no DOM após lock/auto-lock.
  clearInterval(totpInterval);
  totpInterval = null;
  editingItem = null;
  editMode = false;
  selectedId = null;
  items = [];
  $("detail").innerHTML = "";
  $("item-list").innerHTML = "";
  $("list-empty").classList.add("hidden");
  if (searchInput) searchInput.value = "";
  if (clearSearchBtn) clearSearchBtn.classList.add("hidden");
  closeAllDropdowns();
  closeGeneratorModal();
  closeDevicesModal();
  $("devices-list").innerHTML = "";
  $("devices-empty").classList.add("hidden");
  $("gen-password-display").textContent = "";
  closeStepUp(false);
  if (!$("confirm-modal").classList.contains("hidden")) closeConfirm(false);
  // Garante que nenhum segredo (ex.: código de pareamento) fique no modal oculto.
  $("confirm-modal-message").textContent = "";
  resetStepUp();

  // Vault antigo pode ter senha curta: o mínimo de 12 vale só na criação.
  $("master-password").minLength = create ? 12 : 0;
  $("master-password-confirm").minLength = create ? 12 : 0;

  $("auth-hint").textContent = create
    ? I18n.t("auth.subtitle_create")
    : I18n.t("auth.subtitle_unlock");
  $("auth-submit").querySelector("span").textContent = create
    ? I18n.t("auth.create_button")
    : I18n.t("auth.unlock_button");

  $("confirm-group").classList.toggle("hidden", !create);
  $("auth-error").classList.add("hidden");
  $("master-password").value = "";
  $("master-password-confirm").value = "";
  setTimeout(() => $("master-password").focus(), 100);
}

function showMain() {
  $("auth-screen").classList.add("hidden");
  $("main-screen").classList.remove("hidden");
}

async function init() {
  try {
    const status = await api("/api/status");
    setVaultPath(status.path || "");

    if (status.unlocked && token) {
      showMain();
      await loadVaultPath();
      await refreshList();
      return;
    }

    token = "";
    resetStepUp();
    showAuth(!status.exists);
  } catch (err) {
    $("auth-screen").classList.remove("hidden");
    $("auth-error").textContent = err.message;
    $("auth-error").classList.remove("hidden");
  }
}

function setVaultPath(path) {
  $("vault-path").textContent = path || I18n.t("auth.local_path_fallback");
  $("path-label").textContent = path || "";
}

async function loadVaultPath() {
  try {
    const status = await api("/api/status");
    setVaultPath(status.path || "");
  } catch (_) {}
}

// Caps Lock Warning
function checkCapsLock(e) {
  const isCaps = e.getModifierState && e.getModifierState("CapsLock");
  $("caps-warning").classList.toggle("hidden", !isCaps);
}

$("master-password").addEventListener("keydown", checkCapsLock);
$("master-password").addEventListener("keyup", checkCapsLock);

// Master Password Strength on Vault Creation
$("master-password").addEventListener("input", (e) => {
  if (!isCreateMode) return;
  const val = e.target.value;
  const { score, label, className } = evaluatePasswordStrength(val);
  const bar = $("create-strength-bar");
  const text = $("create-strength-text");
  bar.className = `strength-bar ${className}`;
  text.textContent = val ? I18n.t("strength.prefix", label) : I18n.t("auth.strength_label");
});

// Master Password Submit
$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("master-password").value;
  const confirmPw = $("master-password-confirm").value;
  $("auth-error").classList.add("hidden");

  if (isCreateMode && pw !== confirmPw) {
    $("auth-error").textContent = I18n.t("auth.passwords_dont_match");
    $("auth-error").classList.remove("hidden");
    return;
  }

  const submitBtn = $("auth-submit");
  const origText = submitBtn.querySelector("span").textContent;
  submitBtn.disabled = true;
  submitBtn.querySelector("span").textContent = I18n.t("auth.processing");

  try {
    const path = isCreateMode ? "/api/vault/create" : "/api/vault/unlock";
    const res = await api(path, { method: "POST", body: JSON.stringify({ password: pw }) });
    token = res.token;
    resetStepUp();
    $("master-password").value = "";
    $("master-password-confirm").value = "";
    showMain();
    showToast(I18n.t("auth.unlocked_success"), "success");
    await loadVaultPath();
    await refreshList();
  } catch (err) {
    $("auth-error").textContent = err.message;
    $("auth-error").classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
    submitBtn.querySelector("span").textContent = origText;
  }
});

// Vault Path copy in auth screen
$("vault-path-container").addEventListener("click", () => {
  const p = $("vault-path").textContent;
  copyToClipboard(p, I18n.t("toast.vault_path"));
});

// Lock Button
$("lock-btn").addEventListener("click", async () => {
  let exists = true;
  let locked = false;
  try {
    await api("/api/vault/lock", { method: "POST" });
    locked = true;
  } catch (_) {
    // Mesmo com falha de rede, o dashboard esquece o token local.
  } finally {
    token = "";
    resetStepUp();
    // Só afirma bloqueio quando o servidor confirmou; caso contrário, avisa.
    showToast(
      I18n.t(locked ? "toast.vault_locked" : "toast.vault_lock_unconfirmed"),
      locked ? "info" : "error"
    );
    try {
      const status = await api("/api/status");
      exists = Boolean(status.exists);
      setVaultPath("");
    } catch (_) {
      // Se o status falhar, ainda assim limpa a tela e mostra o unlock.
    }
    showAuth(!exists);
  }
});

// ========================================================
// SEARCH & FILTERING
// ========================================================
let searchDebounce = null;
const searchInput = $("search");
const clearSearchBtn = $("clear-search");

searchInput.addEventListener("input", () => {
  const hasVal = searchInput.value.length > 0;
  clearSearchBtn.classList.toggle("hidden", !hasVal);
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => refreshList(), 150);
});

clearSearchBtn.addEventListener("click", () => {
  searchInput.value = "";
  clearSearchBtn.classList.add("hidden");
  searchInput.focus();
  refreshList();
});

// Keyboard shortcuts (Cmd+K / Ctrl+K to search, Esc to close/lock)
window.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "k") {
    e.preventDefault();
    if (!token) return;
    searchInput.focus();
    searchInput.select();
  } else if (e.key === "Escape") {
    // Close modals first
    if (!$("generator-modal").classList.contains("hidden")) {
      closeGeneratorModal();
      return;
    }
    if (!$("confirm-modal").classList.contains("hidden")) {
      closeConfirm(false);
      return;
    }
    if (!$("devices-modal").classList.contains("hidden")) {
      closeDevicesModal();
      return;
    }
    closeAllDropdowns();
  }
});

// Category Filter Chips
document.querySelectorAll(".cat-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    document.querySelectorAll(".cat-chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    currentFilter = chip.getAttribute("data-type");
    renderList();
  });
});

function itemHasTotp(it) {
  return it.type === "totp" || (it.type === "site" && it.hasTotp);
}

function updateCategoryCounts() {
  const counts = { all: items.length, site: 0, password: 0, note: 0, totp: 0 };
  for (const it of items) {
    if (it.type === "site") counts.site++;
    else if (it.type === "password") counts.password++;
    else if (it.type === "note") counts.note++;
    else if (it.type === "totp") counts.totp++;
    if (it.type === "site" && it.hasTotp) counts.totp++;
  }
  $("count-all").textContent = counts.all;
  $("count-site").textContent = counts.site;
  $("count-password").textContent = counts.password;
  $("count-note").textContent = counts.note;
  $("count-totp").textContent = counts.totp;
}

// ========================================================
// ITEMS LIST & REFRESH
// ========================================================
async function refreshList() {
  const q = searchInput.value.trim();
  try {
    items = await api("/api/items" + (q ? `?q=${encodeURIComponent(q)}` : ""));
    updateCategoryCounts();
    renderList();

    if (selectedId && items.some((i) => i.id === selectedId)) {
      if (!editMode) {
        await openItem(selectedId);
      }
    } else if (!editMode) {
      selectedId = null;
      renderEmptyDetail();
    }
  } catch (err) {
    if (err.status === 401 || err.message.includes("não autorizado") || err.message.includes("unauthorized")) {
      token = "";
      resetStepUp();
      init();
    }
  }
}

function getFilteredItems() {
  if (currentFilter === "all") return items;
  if (currentFilter === "totp") return items.filter(itemHasTotp);
  return items.filter((it) => it.type === currentFilter);
}

function renderList() {
  const ul = $("item-list");
  const filtered = getFilteredItems();
  ul.innerHTML = "";

  const emptyEl = $("list-empty");
  if (filtered.length === 0) {
    emptyEl.classList.remove("hidden");
    return;
  }
  emptyEl.classList.add("hidden");

  for (const it of filtered) {
    const li = document.createElement("li");
    li.className = `item-card ${it.id === selectedId ? "active" : ""}`;

    const iconHtml = getItemAvatar(it);
    const typeLabel = labelType(it.type);
    const subtitle = it.type === "site"
      ? (it.hasTotp ? I18n.t("type.site_with_totp") : I18n.t("type.site_with_accounts"))
      : typeLabel;

    li.innerHTML = `
      <div class="item-avatar">${iconHtml}</div>
      <div class="item-info">
        <div class="item-title truncate">${escapeHtml(it.title)}</div>
        <div class="item-subtitle truncate">${escapeHtml(subtitle)}</div>
      </div>
      <span class="item-type-badge badge-${it.type}">${escapeHtml(typeLabel)}</span>
    `;

    li.onclick = () => {
      if (editMode) {
        showConfirm(I18n.t("confirm.discard_title"), I18n.t("confirm.discard_message")).then((ok) => {
          if (ok) {
            editMode = false;
            openItem(it.id);
          }
        });
      } else {
        openItem(it.id);
      }
    };
    ul.appendChild(li);
  }
}

function getItemAvatar(it) {
  if (it.type === "site") return "🌐";
  if (it.type === "password") return "🔑";
  if (it.type === "note") return "📝";
  if (it.type === "totp") return "🛡️";
  return "🔒";
}

function labelType(t) {
  switch (t) {
    case "password": return I18n.t("type.password");
    case "note": return I18n.t("type.note");
    case "totp": return I18n.t("type.totp");
    case "site": return I18n.t("type.site");
    default: return t;
  }
}

function renderEmptyDetail() {
  $("detail").innerHTML = `
    <div class="detail-empty">
      <div class="empty-illustration">
        <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="currentColor" stroke-width="1.5">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          <circle cx="12" cy="16" r="1"></circle>
        </svg>
      </div>
      <h2>${escapeHtml(I18n.t("detail.empty_title"))}</h2>
      <p>${escapeHtml(I18n.t("detail.empty_desc"))}</p>
      <button type="button" class="btn btn-secondary btn-sm" id="empty-create-btn">
        ${escapeHtml(I18n.t("detail.create_first"))}
      </button>
    </div>
  `;
  const btn = $("empty-create-btn");
  if (btn) btn.addEventListener("click", () => $("new-item-btn").click());
}

// ========================================================
// ITEM DETAIL: VIEW MODE
// ========================================================
async function openItem(id) {
  selectedId = id;
  editMode = false;
  renderList();
  clearInterval(totpInterval);

  try {
    const item = await api(`/api/items/${id}`);
    editingItem = JSON.parse(JSON.stringify(item));
    $("detail").innerHTML = renderViewDetail(item);
    bindViewDetail(item);
  } catch (err) {
    showToast(I18n.t("detail.load_error") + err.message, "error");
  }
}

function renderViewDetail(item) {
  const typeLabel = labelType(item.type);
  const avatar = getItemAvatar(item);

  let fieldsHtml = "";

  if (item.type === "password") {
    const p = item.password || {};
    fieldsHtml = `
      <div class="credential-card">
        ${p.url ? `
        <div class="credential-field">
          <span class="field-label">${escapeHtml(I18n.t("field.url"))}</span>
          <span class="field-value truncate">${escapeHtml(p.url)}</span>
          <div class="field-actions">
            <a href="${escapeAttr(formatUrl(p.url))}" target="_blank" rel="noopener noreferrer" class="btn-icon" title="${escapeAttr(I18n.t("field.open_link"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
            </a>
            <button type="button" class="btn-icon" data-copy-field="url" data-copy-label="${escapeAttr(I18n.t("field.url"))}" title="${escapeAttr(I18n.t("field.copy_url"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
        </div>` : ""}

        <div class="credential-field">
          <span class="field-label">${escapeHtml(I18n.t("field.username"))}</span>
          <span class="field-value">${escapeHtml(p.username || "—")}</span>
          ${p.username ? `
          <div class="field-actions">
            <button type="button" class="btn-icon" data-copy-field="username" data-copy-label="${escapeAttr(I18n.t("field.username"))}" title="${escapeAttr(I18n.t("field.copy_username"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>` : ""}
        </div>

        <div class="credential-field">
          <span class="field-label">${escapeHtml(I18n.t("field.password"))}</span>
          <span class="field-value monospace" id="view-password-val">••••••••••••</span>
          <div class="field-actions">
            <button type="button" class="btn-icon" id="toggle-view-password" title="${escapeAttr(I18n.t("field.show_hide"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
            </button>
            <button type="button" class="btn-icon" data-copy-field="password" data-copy-label="${escapeAttr(I18n.t("field.password"))}" title="${escapeAttr(I18n.t("field.copy_password"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
        </div>

        ${p.notes ? `
        <div class="credential-field" style="flex-direction: column; align-items: flex-start; gap: 0.5rem;">
          <div style="display:flex; justify-content:space-between; width: 100%;">
            <span class="field-label">${escapeHtml(I18n.t("field.notes"))}</span>
            <button type="button" class="btn-icon" data-copy-field="notes" data-copy-label="${escapeAttr(I18n.t("field.notes"))}" title="${escapeAttr(I18n.t("field.copy_notes"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
          <div class="field-value" style="white-space: pre-wrap; font-size: 0.85rem; color: var(--text-secondary);">${escapeHtml(p.notes)}</div>
        </div>` : ""}
      </div>
    `;
  } else if (item.type === "site") {
    const s = item.site || {};
    const accounts = s.accounts || [];

    fieldsHtml = `
      <div class="credential-card">
        ${s.domain ? `
        <div class="credential-field">
          <span class="field-label">${escapeHtml(I18n.t("field.domain"))}</span>
          <span class="field-value">${escapeHtml(s.domain)}</span>
        </div>` : ""}
        ${s.url ? `
        <div class="credential-field">
          <span class="field-label">${escapeHtml(I18n.t("field.url"))}</span>
          <span class="field-value truncate">${escapeHtml(s.url)}</span>
          <div class="field-actions">
            <a href="${escapeAttr(formatUrl(s.url))}" target="_blank" rel="noopener noreferrer" class="btn-icon" title="${escapeAttr(I18n.t("field.open_link"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
            </a>
            <button type="button" class="btn-icon" data-copy-field="site-url" data-copy-label="${escapeAttr(I18n.t("field.url"))}" title="${escapeAttr(I18n.t("field.copy_url"))}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
        </div>` : ""}
      </div>

      <div class="account-group-header">
        <h3>${escapeHtml(I18n.t("detail.associated_accounts", accounts.length))}</h3>
      </div>

      ${accounts.map((acc, i) => `
        <div class="account-card-view" data-acc-index="${i}">
          <div class="account-card-header">
            <span class="account-badge">${escapeHtml(acc.label || I18n.t("detail.account_num", i + 1))}</span>
          </div>

          <div class="credential-field">
            <span class="field-label">${escapeHtml(I18n.t("field.username"))}</span>
            <span class="field-value">${escapeHtml(acc.username || "—")}</span>
            ${acc.username ? `
            <div class="field-actions">
              <button type="button" class="btn-icon" data-copy-field="acc-username" data-acc-index="${i}" data-copy-label="${escapeAttr(I18n.t("field.username"))}" title="${escapeAttr(I18n.t("field.copy_username"))}">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
              </button>
            </div>` : ""}
          </div>

          <div class="credential-field">
            <span class="field-label">${escapeHtml(I18n.t("field.password"))}</span>
            <span class="field-value monospace" id="site-acc-pw-${i}">••••••••••••</span>
            <div class="field-actions">
              <button type="button" class="btn-icon toggle-acc-pw" data-index="${i}" title="${escapeAttr(I18n.t("field.show_hide"))}">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
              <button type="button" class="btn-icon" data-copy-field="acc-password" data-acc-index="${i}" data-copy-label="${escapeAttr(I18n.t("field.password"))}" title="${escapeAttr(I18n.t("field.copy_password"))}">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
              </button>
            </div>
          </div>

          ${acc.totp ? `
          <div class="totp-box" id="site-totp-box-${i}">
            <div class="totp-digits-wrap">
              <span style="font-size:0.75rem; color:var(--text-muted); margin-bottom:0.25rem;">${escapeHtml(I18n.t("detail.auth_code_2fa"))}</span>
              <span class="totp-digits" id="totp-code-${i}" title="${escapeAttr(I18n.t("auth.copy_path_title"))}">…</span>
            </div>
            <div class="totp-timer-wrap">
              <div class="totp-circle">
                <svg width="40" height="40" viewBox="0 0 40 40">
                  <circle class="totp-circle-bg" cx="20" cy="20" r="16" stroke-width="3" fill="none"></circle>
                  <circle class="totp-circle-bar" id="totp-circle-bar-${i}" cx="20" cy="20" r="16" stroke-width="3" fill="none" stroke-dasharray="100.5" stroke-dashoffset="0"></circle>
                </svg>
                <span class="totp-sec-num" id="totp-sec-${i}">30</span>
              </div>
              <button type="button" class="btn btn-secondary btn-sm" id="totp-copy-btn-${i}">${escapeHtml(I18n.t("field.copy"))}</button>
            </div>
          </div>` : ""}

          ${acc.notes ? `
          <div class="credential-field" style="flex-direction: column; align-items: flex-start; gap: 0.35rem; padding-top: 0.65rem;">
            <span class="field-label">${escapeHtml(I18n.t("field.notes"))}</span>
            <div class="field-value" style="white-space: pre-wrap; font-size: 0.825rem; color: var(--text-secondary);">${escapeHtml(acc.notes)}</div>
          </div>` : ""}
        </div>
      `).join("")}
    `;
  } else if (item.type === "note") {
    const n = item.note || {};
    fieldsHtml = `
      <div class="credential-card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem;">
          <span class="field-label">${escapeHtml(I18n.t("detail.content"))}</span>
          <button type="button" class="btn btn-secondary btn-sm" data-copy-field="note-body" data-copy-label="${escapeAttr(I18n.t("type.note"))}">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            <span>${escapeHtml(I18n.t("field.copy"))}</span>
          </button>
        </div>
        <div class="field-value" style="white-space: pre-wrap; font-size: 0.95rem; line-height: 1.6; color: var(--text-main); font-family: var(--font-mono); background: var(--bg); padding: 1rem; border-radius: var(--radius); border: 1px solid var(--border);">
          ${escapeHtml(n.body || "—")}
        </div>
      </div>
    `;
  } else if (item.type === "totp") {
    fieldsHtml = `
      <div class="totp-box">
        <div class="totp-digits-wrap">
          <span style="font-size:0.8rem; color:var(--text-muted); margin-bottom:0.25rem;">${escapeHtml(I18n.t("detail.auth_code_2fa"))}</span>
          <span class="totp-digits" id="totp-code-single" title="${escapeAttr(I18n.t("auth.copy_path_title"))}">…</span>
        </div>
        <div class="totp-timer-wrap">
          <div class="totp-circle">
            <svg width="44" height="44" viewBox="0 0 44 44">
              <circle class="totp-circle-bg" cx="22" cy="22" r="18" stroke-width="3.5" fill="none"></circle>
              <circle class="totp-circle-bar" id="totp-circle-bar-single" cx="22" cy="22" r="18" stroke-width="3.5" fill="none" stroke-dasharray="113.1" stroke-dashoffset="0"></circle>
            </svg>
            <span class="totp-sec-num" id="totp-sec-single">30</span>
          </div>
          <button type="button" class="btn btn-primary btn-sm" id="totp-copy-btn-single">${escapeHtml(I18n.t("detail.copy_code"))}</button>
        </div>
      </div>
    `;
  }

  return `
    <div class="detail-container">
      <div class="detail-header">
        <div class="detail-header-left">
          <div class="detail-avatar">${avatar}</div>
          <div>
            <h1 class="detail-title">${escapeHtml(item.title)}</h1>
            <div class="detail-meta">
              <span class="item-type-badge badge-${item.type}">${escapeHtml(typeLabel)}</span>
              ${item.updatedAt ? `<span>${escapeHtml(I18n.t("detail.updated_at", I18n.formatDate(item.updatedAt)))}</span>` : ""}
            </div>
          </div>
        </div>
        <div class="detail-header-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-edit-item">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
            <span>${escapeHtml(I18n.t("detail.edit"))}</span>
          </button>
          <button type="button" class="btn btn-outline-danger btn-sm" id="btn-delete-item" title="${escapeAttr(I18n.t("detail.delete"))}">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
          </button>
        </div>
      </div>

      ${fieldsHtml}
    </div>
  `;
}

function bindViewDetail(item) {
  // Copy buttons: os segredos ficam na closure JS, nunca em atributos do DOM.
  document.querySelectorAll("[data-copy-field]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const field = btn.getAttribute("data-copy-field");
      const label = btn.getAttribute("data-copy-label") || I18n.t("detail.title");
      const idx = parseInt(btn.getAttribute("data-acc-index") || "-1", 10);
      let value = "";
      if (field === "url") value = item.password?.url || "";
      else if (field === "username") value = item.password?.username || "";
      else if (field === "password") value = item.password?.password || "";
      else if (field === "notes") value = item.password?.notes || "";
      else if (field === "site-url") value = item.site?.url || "";
      else if (field === "note-body") value = item.note?.body || "";
      else if (field === "acc-username") value = item.site?.accounts?.[idx]?.username || "";
      else if (field === "acc-password") value = item.site?.accounts?.[idx]?.password || "";
      copyToClipboard(value, label);
    });
  });

  // Edit & Delete handlers
  $("btn-edit-item").onclick = () => startEditMode(item);
  $("btn-delete-item").onclick = () => confirmDeleteItem(item.id, item.title);

  // Toggle Password for single password item
  if (item.type === "password") {
    let revealed = false;
    const toggleBtn = $("toggle-view-password");
    if (toggleBtn) {
      toggleBtn.onclick = () => {
        revealed = !revealed;
        const valEl = $("view-password-val");
        valEl.textContent = revealed ? (item.password?.password || "") : "••••••••••••";
      };
    }
  }

  // Toggle Passwords for site accounts
  if (item.type === "site") {
    document.querySelectorAll(".toggle-acc-pw").forEach((btn) => {
      let isShown = false;
      const idx = parseInt(btn.getAttribute("data-index"), 10);
      btn.onclick = () => {
        isShown = !isShown;
        const pwEl = $(`site-acc-pw-${idx}`);
        const realPw = item.site?.accounts?.[idx]?.password || "";
        pwEl.textContent = isShown ? realPw : "••••••••••••";
      };
    });

    startSiteTotpTimers(item.id, item.site?.accounts || []);
  }

  // Single TOTP timer
  if (item.type === "totp") {
    startSingleTotpTimer(item.id);
  }
}

// ========================================================
// TOTP LIVE TIMERS & ANIMATIONS
// ========================================================
function startSingleTotpTimer(id) {
  clearInterval(totpInterval);

  const tick = async () => {
    try {
      const { code, remaining } = await api(`/api/items/${id}/code`);
      const codeEl = $("totp-code-single");
      const secEl = $("totp-sec-single");
      const circleEl = $("totp-circle-bar-single");

      if (codeEl) {
        codeEl.textContent = formatTotpCode(code);
        codeEl.onclick = () => copyToClipboard(code, I18n.t("toast.totp_code"));
      }
      const copyBtn = $("totp-copy-btn-single");
      if (copyBtn) copyBtn.onclick = () => copyToClipboard(code, I18n.t("toast.totp_code"));

      if (secEl) secEl.textContent = remaining;

      if (circleEl) {
        const circumference = 2 * Math.PI * 18; // r=18 -> ~113.1
        const offset = circumference * (1 - remaining / 30);
        circleEl.style.strokeDashoffset = offset;
        circleEl.className = `totp-circle-bar ${remaining <= 5 ? "danger" : remaining <= 10 ? "warning" : ""}`;
      }
    } catch (_) {}
  };

  tick();
  totpInterval = setInterval(tick, 1000);
}

function startSiteTotpTimers(id, accounts) {
  clearInterval(totpInterval);
  const withTotp = accounts.map((a, i) => (a.totp ? i : -1)).filter((i) => i >= 0);
  if (!withTotp.length) return;

  const tick = async () => {
    for (const i of withTotp) {
      try {
        const { code, remaining } = await api(`/api/items/${id}/code/${i}`);
        const codeEl = $(`totp-code-${i}`);
        const secEl = $(`totp-sec-${i}`);
        const circleEl = $(`totp-circle-bar-${i}`);

        if (codeEl) {
          codeEl.textContent = formatTotpCode(code);
          codeEl.onclick = () => copyToClipboard(code, I18n.t("toast.totp_code"));
        }
        const copyBtn = $(`totp-copy-btn-${i}`);
        if (copyBtn) copyBtn.onclick = () => copyToClipboard(code, I18n.t("toast.totp_code"));

        if (secEl) secEl.textContent = remaining;

        if (circleEl) {
          const circumference = 2 * Math.PI * 16; // r=16 -> ~100.5
          const offset = circumference * (1 - remaining / 30);
          circleEl.style.strokeDashoffset = offset;
          circleEl.className = `totp-circle-bar ${remaining <= 5 ? "danger" : remaining <= 10 ? "warning" : ""}`;
        }
      } catch (_) {}
    }
  };

  tick();
  totpInterval = setInterval(tick, 1000);
}

function formatTotpCode(c) {
  if (!c || c.length !== 6) return c || "—";
  return c.slice(0, 3) + " " + c.slice(3);
}

// ========================================================
// ITEM DETAIL: EDIT / CREATE MODE
// ========================================================
function startEditMode(item) {
  editMode = true;
  editingItem = item;
  clearInterval(totpInterval);
  $("detail").innerHTML = renderEditForm(item);
  bindEditForm(item);
}

function renderEditForm(item) {
  const isNew = !item.id;
  const title = isNew
    ? I18n.t("edit.new_item", labelType(item.type))
    : I18n.t("edit.edit_item", escapeHtml(item.title));

  let fieldsHtml = "";

  if (item.type === "password") {
    const p = item.password || {};
    fieldsHtml = `
      <div class="form-group">
        <label for="f-url">${escapeHtml(I18n.t("edit.url_label"))}</label>
        <input type="text" id="f-url" value="${escapeAttr(p.url || "")}" placeholder="${escapeAttr(I18n.t("edit.url_placeholder"))}" />
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="f-username">${escapeHtml(I18n.t("edit.username_label"))}</label>
          <input type="text" id="f-username" value="${escapeAttr(p.username || "")}" placeholder="user@example.com" />
        </div>
        <div class="form-group">
          <label for="f-password">${escapeHtml(I18n.t("field.password"))}</label>
          <div class="input-with-action">
            <input type="password" id="f-password" value="" placeholder="••••••••••••" autocomplete="new-password" />
            <button type="button" class="btn-icon" id="f-pw-reveal-btn" title="${escapeAttr(I18n.t("field.show_hide"))}">👁</button>
            <button type="button" class="btn-icon" id="f-pw-gen-btn" title="${escapeAttr(I18n.t("edit.generate_password_title"))}">⚡</button>
          </div>
        </div>
      </div>
      <div class="form-group">
        <label for="f-notes">${escapeHtml(I18n.t("edit.notes_label"))}</label>
        <textarea id="f-notes" placeholder="${escapeAttr(I18n.t("edit.notes_placeholder"))}">${escapeHtml(p.notes || "")}</textarea>
      </div>
    `;
  } else if (item.type === "site") {
    const s = item.site || {};
    const accounts = s.accounts || [];

    fieldsHtml = `
      <div class="form-row">
        <div class="form-group">
          <label for="f-domain">${escapeHtml(I18n.t("edit.domain_label"))}</label>
          <input type="text" id="f-domain" value="${escapeAttr(s.domain || "")}" placeholder="example.com" />
        </div>
        <div class="form-group">
          <label for="f-url">${escapeHtml(I18n.t("field.url"))}</label>
          <input type="text" id="f-url" value="${escapeAttr(s.url || "")}" placeholder="https://example.com/login" />
        </div>
      </div>

      <div class="account-group-header">
        <h3>${escapeHtml(I18n.t("edit.site_accounts"))}</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-add-account">${escapeHtml(I18n.t("edit.add_account"))}</button>
      </div>

      <div id="accounts-edit-container">
        ${accounts.map((acc, i) => renderAccountEditBox(acc, i)).join("")}
      </div>
    `;
  } else if (item.type === "note") {
    const n = item.note || {};
    fieldsHtml = `
      <div class="form-group">
        <label for="f-body">${escapeHtml(I18n.t("edit.note_body_label"))}</label>
        <textarea id="f-body" style="min-height: 250px; font-family: var(--font-mono);" placeholder="${escapeAttr(I18n.t("edit.note_body_placeholder"))}">${escapeHtml(n.body || "")}</textarea>
      </div>
    `;
  } else if (item.type === "totp") {
    const t = item.totp || {};
    fieldsHtml = `
      <div class="form-group">
        <label for="f-secret">${escapeHtml(I18n.t("edit.totp_secret_label"))}</label>
        <div class="input-with-action">
          <input type="password" id="f-secret" value="" placeholder="JBSWY3DPEHPK3PXP" autocomplete="off" style="font-family: var(--font-mono); letter-spacing: 0.05em;" />
          <button type="button" class="btn-icon" id="f-secret-reveal-btn" title="${escapeAttr(I18n.t("field.show_hide"))}">👁</button>
        </div>
        <span style="font-size:0.75rem; color:var(--text-muted); display:inline-block; margin-top:0.35rem;">
          ${escapeHtml(I18n.t("edit.totp_secret_hint"))}
        </span>
      </div>
    `;
  }

  return `
    <div class="detail-container">
      <div class="detail-header">
        <h1 class="detail-title">${title}</h1>
      </div>

      <div class="edit-form-card">
        <div class="form-group">
          <label for="f-title">${escapeHtml(I18n.t("edit.item_title"))}</label>
          <input type="text" id="f-title" value="${escapeAttr(item.title || "")}" required placeholder="${escapeAttr(I18n.t("edit.item_title_placeholder"))}" />
        </div>

        ${fieldsHtml}

        <div style="display: flex; justify-content: flex-end; gap: 0.75rem; margin-top: 1.5rem; padding-top: 1rem; border-top: 1px solid var(--border);">
          <button type="button" class="btn btn-secondary" id="btn-cancel-edit">${escapeHtml(I18n.t("edit.cancel"))}</button>
          <button type="button" class="btn btn-primary" id="btn-save-item">${escapeHtml(I18n.t("edit.save"))}</button>
        </div>
      </div>
    </div>
  `;
}

function renderAccountEditBox(acc, i) {
  return `
    <div class="account-edit-box" data-acc-index="${i}">
      <div class="account-edit-header">
        <span class="account-badge">${escapeHtml(I18n.t("detail.account_num", i + 1))}</span>
        <button type="button" class="btn-icon btn-remove-acc" data-index="${i}" title="${escapeAttr(I18n.t("edit.remove_acc_title"))}">✕</button>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>${escapeHtml(I18n.t("edit.acc_label"))}</label>
          <input type="text" class="acc-label" value="${escapeAttr(acc.label || "")}" placeholder="${escapeAttr(I18n.t("edit.acc_label_placeholder"))}" />
        </div>
        <div class="form-group">
          <label>${escapeHtml(I18n.t("edit.username_label"))}</label>
          <input type="text" class="acc-username" value="${escapeAttr(acc.username || "")}" placeholder="email@example.com" />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>${escapeHtml(I18n.t("field.password"))}</label>
          <div class="input-with-action">
            <input type="password" class="acc-password" value="" placeholder="••••••••••••" autocomplete="new-password" />
            <button type="button" class="btn-icon acc-reveal-pw" data-index="${i}" title="${escapeAttr(I18n.t("field.show_hide"))}">👁</button>
            <button type="button" class="btn-icon btn-acc-gen" data-index="${i}" title="${escapeAttr(I18n.t("edit.generate_password_title"))}">⚡</button>
          </div>
        </div>
        <div class="form-group">
          <label>${escapeHtml(I18n.t("edit.acc_totp"))}</label>
          <div class="input-with-action">
            <input type="password" class="acc-totp" value="" placeholder="Base32 TOTP secret" autocomplete="off" />
            <button type="button" class="btn-icon acc-reveal-totp" data-index="${i}" title="${escapeAttr(I18n.t("field.show_hide"))}">👁</button>
          </div>
        </div>
      </div>
      <div class="form-group">
        <label>${escapeHtml(I18n.t("edit.acc_notes"))}</label>
        <textarea class="acc-notes" style="min-height: 60px;" placeholder="${escapeAttr(I18n.t("edit.acc_notes_placeholder"))}">${escapeHtml(acc.notes || "")}</textarea>
      </div>
    </div>
  `;
}

function bindEditForm(item) {
  // Cancel button
  $("btn-cancel-edit").onclick = () => {
    editMode = false;
    if (item.id) {
      openItem(item.id);
    } else {
      renderEmptyDetail();
    }
  };

  // Save button
  $("btn-save-item").onclick = () => saveItemChanges(item);

  // Senha existente não vai para value=; o botão de revelar a carrega sob demanda.
  const pwInput = $("f-password");
  if (pwInput) {
    pwInput.addEventListener("input", () => {
      pwInput.dataset.dirty = "1";
    });
    const reveal = $("f-pw-reveal-btn");
    if (reveal) {
      reveal.onclick = () => {
        if (!pwInput.value && pwInput.dataset.dirty !== "1") {
          pwInput.value = item.password?.password || "";
        }
        pwInput.type = pwInput.type === "password" ? "text" : "password";
      };
    }
  }
  if ($("f-secret-reveal-btn")) {
    $("f-secret-reveal-btn").onclick = () => {
      const secret = $("f-secret");
      if (!secret) return;
      // Semente existente não vai para value=; carrega só no gesto de revelar.
      if (!secret.value && secret.dataset.dirty !== "1") {
        secret.value = item.totp?.secret || "";
      }
      secret.type = secret.type === "password" ? "text" : "password";
    };
    const secretInput = $("f-secret");
    if (secretInput) {
      secretInput.addEventListener("input", () => {
        secretInput.dataset.dirty = "1";
      });
    }
  }

  // Password Generator shortcut for single password
  const pwGenBtn = $("f-pw-gen-btn");
  if (pwGenBtn) {
    pwGenBtn.onclick = () => {
      if (pwInput) pwInput.dataset.dirty = "1";
      openGeneratorForInput($("f-password"));
    };
  }

  // Site accounts handlers
  if (item.type === "site") {
    $("btn-add-account").onclick = () => {
      const currentAccs = collectSiteAccountsFromDOM(item.site?.accounts || []);
      currentAccs.push({ label: "", username: "", password: "", totp: "", notes: "" });
      item.site = item.site || {};
      item.site.accounts = currentAccs;
      $("accounts-edit-container").innerHTML = currentAccs.map((acc, i) => renderAccountEditBox(acc, i)).join("");
      bindSiteAccountButtons(currentAccs);
    };

    bindSiteAccountButtons(item.site?.accounts || []);
  }
}

function bindSiteAccountButtons(accounts = []) {
  document.querySelectorAll(".btn-remove-acc").forEach((btn) => {
    btn.onclick = () => {
      const idx = parseInt(btn.getAttribute("data-index"), 10);
      const accs = collectSiteAccountsFromDOM(accounts);
      accs.splice(idx, 1);
      $("accounts-edit-container").innerHTML = accs.map((acc, i) => renderAccountEditBox(acc, i)).join("");
      if (editingItem) editingItem.site = { ...(editingItem.site || {}), accounts: accs };
      bindSiteAccountButtons(accs);
    };
  });

  document.querySelectorAll(".btn-acc-gen").forEach((btn) => {
    btn.onclick = () => {
      const idx = parseInt(btn.getAttribute("data-index"), 10);
      const card = document.querySelector(`.account-edit-box[data-acc-index="${idx}"]`);
      if (card) {
        const input = card.querySelector(".acc-password");
        if (input) input.dataset.dirty = "1";
        openGeneratorForInput(input);
      }
    };
  });

  document.querySelectorAll(".acc-reveal-pw").forEach((btn) => {
    btn.onclick = () => {
      const idx = parseInt(btn.getAttribute("data-index"), 10);
      const input = document.querySelector(`.account-edit-box[data-acc-index="${idx}"] .acc-password`);
      if (!input) return;
      if (!input.value && input.dataset.dirty !== "1") {
        input.value = accounts[idx]?.password || "";
      }
      input.type = input.type === "password" ? "text" : "password";
    };
  });

  document.querySelectorAll(".acc-reveal-totp").forEach((btn) => {
    btn.onclick = () => {
      const idx = parseInt(btn.getAttribute("data-index"), 10);
      const input = document.querySelector(`.account-edit-box[data-acc-index="${idx}"] .acc-totp`);
      if (!input) return;
      if (!input.value && input.dataset.dirty !== "1") {
        input.value = accounts[idx]?.totp || "";
      }
      input.type = input.type === "password" ? "text" : "password";
    };
  });

  // Campos de segredo marcam "dirty" ao digitar: limpar de propósito não volta
  // a herdar o valor antigo no save.
  document.querySelectorAll(".account-edit-box .acc-password, .account-edit-box .acc-totp").forEach((input) => {
    input.addEventListener("input", () => {
      input.dataset.dirty = "1";
    });
  });
}

function collectSiteAccountsFromDOM(fallback = []) {
  return [...document.querySelectorAll(".account-edit-box")].map((box, i) => {
    const pwInput = box.querySelector(".acc-password");
    let password = "";
    if (pwInput?.value) {
      password = pwInput.value;
    } else if (pwInput?.dataset.dirty === "1") {
      password = "";
    } else {
      password = fallback[i]?.password || "";
    }
    let totp = "";
    const totpInput = box.querySelector(".acc-totp");
    if (totpInput?.value) {
      totp = totpInput.value.trim();
    } else if (totpInput?.dataset.dirty === "1") {
      totp = "";
    } else {
      totp = fallback[i]?.totp || "";
    }
    return {
      label: box.querySelector(".acc-label")?.value.trim() || "",
      username: box.querySelector(".acc-username")?.value.trim() || "",
      password,
      totp,
      notes: box.querySelector(".acc-notes")?.value || "",
    };
  });
}

// Mesma normalização usada pelo servidor para comparar domínios.
function hostOf(value) {
  let raw = String(value || "").trim();
  if (!raw) return "";
  if (!/:\/\//.test(raw)) raw = "https://" + raw;
  try {
    return new URL(raw).hostname.toLowerCase().replace(/^www\./, "");
  } catch (_) {
    return "";
  }
}

function repointURL(url, newHost) {
  if (!url || !newHost) return url;
  try {
    const u = new URL(/:\/\//.test(url) ? url : "https://" + url);
    u.host = newHost;
    return u.toString();
  } catch (_) {
    return url;
  }
}

async function confirmDomainChange(oldHost, newHost) {
  return showConfirm(
    I18n.t("edit.domain_change_title"),
    I18n.t("edit.domain_change_desc", oldHost || "—", newHost || "—"),
    I18n.t("edit.domain_change_confirm"),
    true
  );
}

async function saveItemChanges(prev) {
  const title = $("f-title").value.trim();
  if (!title) {
    showToast(I18n.t("edit.title_required"), "error");
    $("f-title").focus();
    return;
  }

  const isNew = !prev.id;
  const body = {
    id: prev.id || undefined,
    type: prev.type,
    title,
    updatedAt: prev.updatedAt,
  };
  let confirmDomain = "";

  if (prev.type === "password") {
    const pwInput = $("f-password");
    const password = pwInput && pwInput.value === "" && pwInput.dataset.dirty !== "1"
      ? (prev.password?.password || "")
      : (pwInput?.value || "");
    const newURL = $("f-url").value.trim();
    if (!isNew) {
      const oldHost = hostOf(prev.password?.url);
      const newHost = hostOf(newURL);
      if (oldHost && newHost && oldHost !== newHost) {
        if (!(await confirmDomainChange(oldHost, newHost))) return;
        confirmDomain = `${oldHost}->${newHost}`;
      }
    }
    body.password = {
      url: newURL,
      username: $("f-username").value.trim(),
      password,
      notes: $("f-notes").value,
    };
  } else if (prev.type === "site") {
    let domain = $("f-domain")?.value.trim() || "";
    let url = $("f-url")?.value.trim() || "";
    if (!isNew) {
      const oldHost = hostOf(prev.site?.domain || prev.site?.url);
      const newHost = hostOf(domain);
      if (oldHost && newHost && oldHost !== newHost) {
        // Se a URL continuar no host antigo, reaponta junto para manter
        // domínio e URL coerentes (o servidor confirma A->B).
        if (url && hostOf(url) === oldHost) url = repointURL(url, newHost);
        if (!(await confirmDomainChange(oldHost, newHost))) return;
        confirmDomain = `${oldHost}->${newHost}`;
      }
    }
    body.site = {
      domain,
      url,
      notes: prev.site?.notes || "",
      accounts: collectSiteAccountsFromDOM(prev.site?.accounts || []),
    };
  } else if (prev.type === "note") {
    body.note = {
      body: $("f-body").value,
    };
  } else if (prev.type === "totp") {
    const secretInput = $("f-secret");
    const secret =
      secretInput && secretInput.value === "" && secretInput.dataset.dirty !== "1"
        ? prev.totp?.secret || ""
        : secretInput?.value.trim() || "";
    body.totp = { secret };
  }
  if (confirmDomain) body.confirmDomain = confirmDomain;

  // Toda criação/edição exige step-up (inclusive POST de item novo).
  const ok = await ensureStepUp();
  if (!ok) return;

  try {
    let saved;
    if (isNew) {
      saved = await api("/api/items", { method: "POST", body: JSON.stringify(body) });
      showToast(I18n.t("edit.created_success"), "success");
    } else {
      saved = await api(`/api/items/${prev.id}`, { method: "PUT", body: JSON.stringify(body) });
      showToast(I18n.t("edit.saved_success"), "success");
    }

    editMode = false;
    selectedId = saved.id;
    await refreshList();
    await openItem(saved.id);
  } catch (err) {
    if (err.status === 403 && String(err.message).toLowerCase().includes("step-up")) {
      // api() já pediu a senha e tentou de novo; se veio até aqui, o usuário
      // cancelou ou a senha falhou.
      return;
    }
    if (err.status === 409) {
      // Preserva o rascunho; só recarrega se o usuário pedir.
      const reload = await showConfirm(
        I18n.t("edit.conflict_title"),
        I18n.t("edit.conflict_keep"),
        I18n.t("edit.reload"),
        false
      );
      if (reload) {
        editMode = false;
        await refreshList();
        await openItem(prev.id);
      } else {
        showToast(I18n.t("edit.conflict_kept"), "info");
      }
      return;
    }
    showToast(I18n.t("edit.save_error") + err.message, "error");
  }
}

async function confirmDeleteItem(id, title) {
  const confirmed = await showConfirm(
    I18n.t("delete.title"),
    I18n.t("delete.message", title)
  );
  if (!confirmed) return;

  const ok = await ensureStepUp();
  if (!ok) return;

  try {
    await api(`/api/items/${id}`, { method: "DELETE" });
    showToast(I18n.t("delete.success"), "info");
    selectedId = null;
    await refreshList();
    renderEmptyDetail();
  } catch (err) {
    if (err.status === 403 && String(err.message).toLowerCase().includes("step-up")) {
      // api() já cuidou do step-up.
      return;
    }
    showToast(I18n.t("delete.error") + err.message, "error");
  }
}

// ========================================================
// CREATE NEW ITEM POPUP
// ========================================================
function createNewItem(type) {
  closeAllDropdowns();
  selectedId = null;
  const baseTitle = type === "site"
    ? I18n.t("draft.new_site")
    : type === "password"
    ? I18n.t("draft.new_password")
    : type === "note"
    ? I18n.t("draft.new_note")
    : I18n.t("draft.new_totp");

  const defaultAccLabel = I18n.t("draft.default_account_label");

  const draft = {
    id: "",
    type,
    title: baseTitle,
    site: type === "site" ? { domain: "", url: "", accounts: [{ label: defaultAccLabel, username: "", password: "", totp: "", notes: "" }] } : undefined,
    password: type === "password" ? { url: "", username: "", password: "", notes: "" } : undefined,
    note: type === "note" ? { body: "" } : undefined,
    totp: type === "totp" ? { secret: "" } : undefined,
  };

  startEditMode(draft);
}

$("new-site").onclick = () => createNewItem("site");
$("new-password").onclick = () => createNewItem("password");
$("new-note").onclick = () => createNewItem("note");
$("new-totp").onclick = () => createNewItem("totp");

// Dropdowns Handling
function closeAllDropdowns() {
  $("tools-menu").classList.add("hidden");
  $("new-item-menu").classList.add("hidden");
  $("lang-menu")?.classList.add("hidden");
  $("tools-dropdown").classList.remove("open");
  $("lang-dropdown")?.classList.remove("open");
}

$("new-item-btn").onclick = (e) => {
  e.stopPropagation();
  const menu = $("new-item-menu");
  const isHidden = menu.classList.contains("hidden");
  closeAllDropdowns();
  if (isHidden) menu.classList.remove("hidden");
};

$("tools-btn").onclick = (e) => {
  e.stopPropagation();
  const menu = $("tools-menu");
  const isHidden = menu.classList.contains("hidden");
  closeAllDropdowns();
  if (isHidden) {
    menu.classList.remove("hidden");
    $("tools-dropdown").classList.add("open");
    refreshAutostartLabel();
  }
};

// Language Dropdown
$("lang-btn").onclick = (e) => {
  e.stopPropagation();
  const menu = $("lang-menu");
  const isHidden = menu.classList.contains("hidden");
  closeAllDropdowns();
  if (isHidden) {
    menu.classList.remove("hidden");
    $("lang-dropdown").classList.add("open");
  }
};

document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
  btn.onclick = (e) => {
    e.stopPropagation();
    const lang = btn.getAttribute("data-lang-choice");
    I18n.setLanguage(lang);
    closeAllDropdowns();
  };
});

document.querySelectorAll(".auth-lang-pill").forEach((btn) => {
  btn.onclick = () => {
    const lang = btn.getAttribute("data-lang");
    I18n.setLanguage(lang);
  };
});

// React to language changes
I18n.onLanguageChange(() => {
  renderList();
  if (editMode && editingItem) {
    startEditMode(editingItem);
  } else if (selectedId) {
    openItem(selectedId);
  } else {
    renderEmptyDetail();
  }
  if (!token) {
    showAuth(isCreateMode);
  }
  refreshAutostartLabel();
  if (!$("generator-modal").classList.contains("hidden")) {
    updateGeneratorDisplay();
  }
});

async function refreshAutostartLabel() {
  const label = $("autostart-toggle-label");
  if (!label) return;
  try {
    const info = await api("/api/autostart");
    label.textContent = info.enabled
      ? I18n.t("tools.autostart_disable")
      : I18n.t("tools.autostart_enable");
  } catch (_) {
    label.textContent = I18n.t("tools.autostart_enable");
  }
}

$("extension-connect").onclick = async (e) => {
  e.stopPropagation();
  closeAllDropdowns();
  if (!(await ensureStepUp())) return;
  try {
    const { code } = await api("/api/devices/pair/code", { method: "POST" });
    await showConfirm(
      I18n.t("ext.modal_title"),
      I18n.t("ext.pair_desc", code),
      "OK",
      false
    );
  } catch (err) {
    showToast(err.message, "error");
  }
};

function closeDevicesModal() {
  $("devices-modal").classList.add("hidden");
}

async function refreshDevicesList() {
  const list = $("devices-list");
  list.innerHTML = "";
  let devices = [];
  try {
    devices = await api("/api/devices");
  } catch (err) {
    showToast(err.message, "error");
    return;
  }
  $("devices-empty").classList.toggle("hidden", devices.length > 0);
  devices.forEach((device) => {
    const row = document.createElement("div");
    row.className = "device-row";
    const info = document.createElement("div");
    info.className = "device-info";
    const name = document.createElement("strong");
    name.textContent = device.name || device.id;
    const meta = document.createElement("span");
    meta.className = "device-meta";
    const created = device.createdAt
      ? new Date(device.createdAt).toLocaleDateString()
      : "—";
    const used = device.lastUsedAt
      ? new Date(device.lastUsedAt).toLocaleString()
      : I18n.t("devices.never");
    const expires = device.expiresAt
      ? new Date(device.expiresAt).toLocaleDateString()
      : "—";
    const expiredLabel = device.expired ? ` (${I18n.t("devices.expired")})` : "";
    meta.textContent = `${I18n.t("devices.created")}: ${created} · ${I18n.t("devices.last_used")}: ${used} · ${I18n.t("devices.expires")}: ${expires}${expiredLabel}`;
    info.appendChild(name);
    info.appendChild(meta);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-danger btn-sm";
    btn.textContent = I18n.t("devices.revoke");
    btn.addEventListener("click", async () => {
      const ok = await showConfirm(
        I18n.t("devices.revoke"),
        I18n.t("devices.revoke_desc", device.name || device.id),
        I18n.t("devices.revoke"),
        true
      );
      if (!ok) return;
      try {
        await api(`/api/devices/${encodeURIComponent(device.id)}`, { method: "DELETE" });
        showToast(I18n.t("devices.revoked"), "success");
        await refreshDevicesList();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    row.appendChild(info);
    row.appendChild(btn);
    list.appendChild(row);
  });
}

$("extension-devices").onclick = async (e) => {
  e.stopPropagation();
  closeAllDropdowns();
  $("devices-modal").classList.remove("hidden");
  await refreshDevicesList();
};
$("devices-close").onclick = closeDevicesModal;
$("devices-close-icon").onclick = closeDevicesModal;

$("autostart-toggle").onclick = async (e) => {
  e.stopPropagation();
  closeAllDropdowns();
  try {
    const cur = await api("/api/autostart");
    const enable = !cur.enabled;
    const ok = await showConfirm(
      enable ? I18n.t("autostart.confirm_enable_title") : I18n.t("autostart.confirm_disable_title"),
      enable ? I18n.t("autostart.confirm_enable_desc") : I18n.t("autostart.confirm_disable_desc"),
      enable ? I18n.t("autostart.btn_enable") : I18n.t("autostart.btn_disable"),
      false
    );
    if (!ok) return;
    if (!(await ensureStepUp())) return;
    const info = await api("/api/autostart", {
      method: "POST",
      body: JSON.stringify({ enable }),
    });
    showToast(
      info.enabled
        ? I18n.t("autostart.success_enabled")
        : I18n.t("autostart.success_disabled"),
      "success"
    );
    refreshAutostartLabel();
  } catch (err) {
    showToast(err.message, "error");
  }
};

window.addEventListener("click", () => closeAllDropdowns());

// ========================================================
// PASSWORD GENERATOR MODAL & LOGIC
// ========================================================
function generateSecurePassword(length = 20, opts = {}) {
  const { upper = true, lower = true, numbers = true, symbols = true } = opts;
  let chars = "";
  if (upper) chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  if (lower) chars += "abcdefghijklmnopqrstuvwxyz";
  if (numbers) chars += "0123456789";
  if (symbols) chars += "!@#$%^&*()_+-=[]{}|;:,.<>?";

  if (!chars) chars = "abcdefghijklmnopqrstuvwxyz";

  const array = new Uint32Array(length);
  window.crypto.getRandomValues(array);
  let res = "";
  for (let i = 0; i < length; i++) {
    res += chars[array[i] % chars.length];
  }
  return res;
}

function evaluatePasswordStrength(password) {
  if (!password) return { score: 0, label: I18n.t("strength.empty"), className: "" };
  let score = 0;
  if (password.length >= 8) score++;
  if (password.length >= 14) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  if (score <= 1) return { score: 1, label: I18n.t("strength.weak"), className: "weak" };
  if (score <= 3) return { score: 2, label: I18n.t("strength.fair"), className: "fair" };
  if (score === 4) return { score: 3, label: I18n.t("strength.good"), className: "good" };
  return { score: 4, label: I18n.t("strength.strong"), className: "strong" };
}

function updateGeneratorDisplay() {
  const len = parseInt($("gen-length").value, 10);
  $("gen-length-val").textContent = len;
  const lengthContainer = document.querySelector('label[for="gen-length"]');
  if (lengthContainer) {
    lengthContainer.innerHTML = I18n.t("generator.length", `<strong id="gen-length-val">${len}</strong>`);
  }

  const opts = {
    upper: $("gen-opt-upper").checked,
    lower: $("gen-opt-lower").checked,
    numbers: $("gen-opt-numbers").checked,
    symbols: $("gen-opt-symbols").checked,
  };

  const pw = generateSecurePassword(len, opts);
  $("gen-password-display").textContent = pw;

  const { label, className } = evaluatePasswordStrength(pw);
  $("gen-strength-bar").className = `strength-bar ${className}`;
  $("gen-strength-text").textContent = I18n.t("strength.prefix", label);
}

function openGeneratorModal(forInput = null) {
  targetPasswordInput = forInput;
  const applyBtn = $("gen-apply-btn");
  if (forInput) {
    applyBtn.classList.remove("hidden");
  } else {
    applyBtn.classList.add("hidden");
  }
  updateGeneratorDisplay();
  $("generator-modal").classList.remove("hidden");
}

function closeGeneratorModal() {
  $("generator-modal").classList.add("hidden");
  targetPasswordInput = null;
}

function openGeneratorForInput(inputEl) {
  openGeneratorModal(inputEl);
}

$("open-generator-btn").onclick = () => openGeneratorModal(null);
$("close-generator-modal").onclick = closeGeneratorModal;
$("gen-close-btn").onclick = closeGeneratorModal;
$("gen-refresh-btn").onclick = updateGeneratorDisplay;

$("gen-length").oninput = updateGeneratorDisplay;
$("gen-opt-upper").onchange = updateGeneratorDisplay;
$("gen-opt-lower").onchange = updateGeneratorDisplay;
$("gen-opt-numbers").onchange = updateGeneratorDisplay;
$("gen-opt-symbols").onchange = updateGeneratorDisplay;

$("gen-copy-btn").onclick = () => {
  const pw = $("gen-password-display").textContent;
  copyToClipboard(pw, I18n.t("generator.copied"));
};

$("gen-apply-btn").onclick = () => {
  const pw = $("gen-password-display").textContent;
  if (targetPasswordInput) {
    targetPasswordInput.value = pw;
    targetPasswordInput.dispatchEvent(new Event("input"));
    showToast(I18n.t("generator.applied"), "success");
  }
  closeGeneratorModal();
};

// ========================================================
// BITWARDEN IMPORT & DOMAIN MERGE
// ========================================================
$("import-bitwarden").onclick = () => {
  closeAllDropdowns();
  $("import-file").click();
};

$("import-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;

  const confirmed = await showConfirm(
    I18n.t("import.confirm_title"),
    I18n.t("import.confirm_desc", file.name),
    I18n.t("import.btn"),
    false
  );
  if (!confirmed) return;

  if (!(await ensureStepUp())) return;

  try {
    const text = await file.text();
    const data = await api("/api/import/bitwarden", { method: "POST", body: text });
    const dup = data.duplicates ? I18n.t("import.duplicates_removed", data.duplicates) : "";
    showToast(I18n.t("import.success", data.sites, data.accounts, data.notes, dup), "success");
    if (data.failed) {
      showToast(I18n.t("import.partial", data.failed), "error");
    }
    // Recarrega sempre: o relatório pode ter gravado menos do que o arquivo.
    await refreshList();
  } catch (err) {
    showToast(I18n.t("import.error") + err.message, "error");
  }
});

$("merge-domain").onclick = async () => {
  closeAllDropdowns();
  const confirmed = await showConfirm(
    I18n.t("merge.confirm_title"),
    I18n.t("merge.confirm_desc"),
    I18n.t("merge.btn"),
    true
  );
  if (!confirmed) return;
  if (!(await ensureStepUp())) return;

  try {
    const data = await api("/api/vault/merge-by-domain", { method: "POST" });
    showToast(I18n.t("merge.success", data.sitesCreated, data.accounts), "success");
    await refreshList();
  } catch (err) {
    showToast(I18n.t("merge.error") + err.message, "error");
  }
};

$("dedup-sites").onclick = async () => {
  closeAllDropdowns();
  const confirmed = await showConfirm(
    I18n.t("dedup.confirm_title"),
    I18n.t("dedup.confirm_desc"),
    I18n.t("dedup.btn"),
    true
  );
  if (!confirmed) return;
  if (!(await ensureStepUp())) return;
  try {
    const data = await api("/api/vault/dedup", { method: "POST" });
    showToast(I18n.t("dedup.success", data.removed, data.sites), "success");
    await refreshList();
  } catch (err) {
    showToast(I18n.t("dedup.error") + err.message, "error");
  }
};

// Toggle password inputs globally
document.querySelectorAll(".toggle-password").forEach((btn) => {
  btn.onclick = () => {
    const targetId = btn.getAttribute("data-target");
    const input = $(targetId);
    if (!input) return;
    const isPw = input.type === "password";
    input.type = isPw ? "text" : "password";
  };
});

// ========================================================
// FORMATTERS & HELPERS
// ========================================================
function escapeHtml(s) {
  if (s == null) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function escapeAttr(s) {
  return escapeHtml(s);
}

function formatUrl(url) {
  if (!url) return "#";
  if (!/^https?:\/\//i.test(url)) {
    return "https://" + url;
  }
  return url;
}

function formatDate(isoStr) {
  return I18n.formatDate(isoStr);
}

// Start application
const initialEmptyCreate = $("empty-create-btn");
if (initialEmptyCreate) {
  initialEmptyCreate.addEventListener("click", () => $("new-item-btn").click());
}

init().catch((e) => {
  showAuth(false);
  $("auth-error").textContent = e.message;
  $("auth-error").classList.remove("hidden");
});
