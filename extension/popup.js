const $ = (id) => document.getElementById(id);

let detailCred = null;
let currentTab = null;

function showView(name) {
  closeDetail();
  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  const view = $(`view-${name}`);
  if (view) view.classList.remove("hidden");
  try {
    if (window.ExtI18n?.apply) ExtI18n.apply();
  } catch (_) {}
}

async function send(msg) {
  try {
    return await chrome.runtime.sendMessage(msg);
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}

async function openDashboard() {
  await send({ type: "openDashboard" });
  window.close();
}

async function activeTabUrl() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.url || "";
}

function showOffline(message) {
  showView("offline");
  if (message) $("offline-msg").textContent = message;
}

async function init() {
  await lpMigrateLegacy().catch(() => {});
  showView("offline");
  const res = await send({ type: "status" });
  if (!res?.ok) {
    showOffline(res?.error || ExtI18n.t("offline.hint"));
    return;
  }
  const st = res.status || {};
  if (!st.vaultExists) {
    $("offline-msg").textContent = ExtI18n.t("offline.hint");
    return;
  }
  if (!st.paired) {
    showView("pair");
    return;
  }
  if (!st.unlocked) {
    showView("locked");
    return;
  }
  await refreshMain();
}

async function refreshMain() {
  showView("main");
  $("list-error").classList.add("hidden");
  const url = await activeTabUrl();
  currentTab = url;
  const hint = $("tab-hint");
  if (url && !url.startsWith("https://")) {
    hint.textContent = ExtI18n.t("err.open_http");
    hint.classList.remove("hidden");
    $("list-empty").classList.add("hidden");
    $("list-matches").innerHTML = "";
    return;
  }
  if (url) {
    try {
      hint.textContent = new URL(url).hostname;
      hint.classList.remove("hidden");
    } catch (_) {
      hint.classList.add("hidden");
    }
  } else {
    hint.classList.add("hidden");
  }

  const res = await send({ type: "matchForActiveTab" });
  if (!res?.ok) {
    if (res?.notPaired) {
      showView("pair");
      return;
    }
    if (res?.locked) {
      showView("locked");
      return;
    }
    if (res?.offline) {
      showOffline(res?.error || ExtI18n.t("offline.hint"));
      return;
    }
    $("list-error").textContent = res?.error || ExtI18n.t("main.load_error");
    $("list-error").classList.remove("hidden");
    return;
  }
  renderMatches(res.creds || []);
}

function renderMatches(creds) {
  const ul = $("list-matches");
  ul.innerHTML = "";
  $("list-empty").classList.toggle("hidden", creds.length > 0);

  creds.forEach((cred) => {
    const li = document.createElement("li");
    const title = cred.label || cred.username || "Login";
    li.innerHTML = `
      <div class="item-title">${escapeHtml(title)}</div>
      <div class="item-meta">${escapeHtml(cred.username || "")}${cred.hasTotp ? " · 2FA" : ""}</div>
      <div class="btn-row">
        <button type="button" class="btn secondary btn-view">${escapeHtml(ExtI18n.t("main.btn_view"))}</button>
        <button type="button" class="btn btn-fill">${escapeHtml(ExtI18n.t("main.btn_fill"))}</button>
      </div>
    `;
    li.querySelector(".btn-view").addEventListener("click", (e) => {
      e.stopPropagation();
      openDetail(cred);
    });
    li.querySelector(".btn-fill").addEventListener("click", (e) => {
      e.stopPropagation();
      fillCredential(cred);
    });
    ul.appendChild(li);
  });
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function openDetail(cred) {
  detailCred = cred;
  $("detail-title").textContent = cred.label || cred.username || ExtI18n.t("detail.title");
  $("detail-user").textContent = cred.username || "—";
  $("detail-totp-block").classList.toggle("hidden", !cred.hasTotp);
  $("modal-detail").classList.remove("hidden");
}

function closeDetail() {
  detailCred = null;
  $("modal-detail").classList.add("hidden");
}

function missingLabel(missing) {
  const labels = { username: "usuário", password: "senha", totp: "2FA" };
  const lang = ExtI18n.getLang?.() || "en";
  const en = { username: "username", password: "password", totp: "2FA" };
  const es = { username: "usuario", password: "contraseña", totp: "2FA" };
  const dict = lang === "pt" ? labels : lang === "es" ? es : en;
  return (missing || []).map((k) => dict[k] || k).join(", ");
}

async function fillCredential(cred) {
  const res = await send({
    type: "fill",
    itemId: cred.itemId,
    accountIndex: cred.accountIndex,
  });
  if (res?.ok) {
    if (res.partial) {
      // Sucesso parcial explícito: nunca fingir que preencheu tudo.
      alert(ExtI18n.t("fill.partial", missingLabel(res.missing)));
    }
    window.close();
    return;
  }
  const code = String(res?.code || "");
  const msg = String(res?.error || "");
  if (code === "content_unreachable") {
    alert(ExtI18n.t("err.reload_page"));
  } else if (code === "fill_no_fields") {
    alert(ExtI18n.t("err.no_fields"));
  } else if (code === "app_offline") {
    showOffline(msg || ExtI18n.t("offline.hint"));
  } else if (code === "device_revoked" || code === "device_expired" || code === "not_paired") {
    showView("pair");
  } else if (code === "locked") {
    showView("locked");
  } else {
    alert(msg || ExtI18n.t("err.reload_page"));
  }
}

$("pair-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("pair-error").classList.add("hidden");
  const code = $("pair-code").value.trim();
  const res = await send({ type: "pair", code });
  if (res?.ok) {
    $("pair-code").value = "";
    await init();
    return;
  }
  $("pair-error").textContent =
    res?.code === "app_offline"
      ? res?.error || ExtI18n.t("offline.hint")
      : res?.error || ExtI18n.t("pair.error");
  $("pair-error").classList.remove("hidden");
  $("pair-code").value = "";
});

$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("unlock-error").classList.add("hidden");
  const input = $("master-pw");
  const pw = input.value;
  try {
    const res = await send({ type: "unlock", password: pw });
    if (!res?.ok) {
      $("unlock-error").textContent = res?.error || ExtI18n.t("locked.failed");
      $("unlock-error").classList.remove("hidden");
      return;
    }
    await refreshMain();
  } finally {
    input.value = "";
  }
});

$("lock-btn").addEventListener("click", async () => {
  const res = await send({ type: "lock" });
  if (!res?.ok) {
    // Não fingir bloqueio: mostra o erro e orienta fechar pelo dashboard.
    const err = $("list-error");
    err.textContent = ExtI18n.t("err.lock_failed_dashboard");
    err.classList.remove("hidden");
    return;
  }
  showView("locked");
});

$("detail-fill").addEventListener("click", () => {
  if (detailCred) fillCredential(detailCred);
});
$("detail-open-dashboard").addEventListener("click", openDashboard);
$("detail-close").addEventListener("click", closeDetail);

$("dashboard-btn").addEventListener("click", openDashboard);
$("offline-open-dashboard").addEventListener("click", openDashboard);
$("pair-open-dashboard").addEventListener("click", openDashboard);
$("locked-open-dashboard").addEventListener("click", openDashboard);

$("retry-btn").addEventListener("click", init);

const langSelect = $("popup-lang-select");
if (langSelect) {
  langSelect.addEventListener("change", (e) => ExtI18n.setLang(e.target.value));
}

ExtI18n.onLanguageChange((_eff, stored) => {
  if (langSelect) langSelect.value = stored || "auto";
  if (!$("view-main").classList.contains("hidden")) {
    refreshMain();
  }
});

ExtI18n.init((_eff, stored) => {
  if (langSelect) langSelect.value = stored || "auto";
  init();
});
