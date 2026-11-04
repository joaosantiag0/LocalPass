// Content script do LocalPass: popup inline sob o campo de senha/usuário e preenchimento automático.

let isOrphaned = false;

function isExtensionValid() {
  if (isOrphaned) return false;
  try {
    if (typeof chrome === "undefined" || !chrome || !chrome.runtime || !chrome.runtime.id) {
      cleanupOrphaned();
      return false;
    }
    return true;
  } catch (_) {
    cleanupOrphaned();
    return false;
  }
}

function cleanupOrphaned() {
  if (isOrphaned) return;
  isOrphaned = true;

  if (typeof badgeCheckTimer !== "undefined" && badgeCheckTimer) {
    clearTimeout(badgeCheckTimer);
    badgeCheckTimer = null;
  }
  if (typeof pendingPromptTimer !== "undefined" && pendingPromptTimer) {
    clearTimeout(pendingPromptTimer);
    pendingPromptTimer = null;
  }

  try {
    if (typeof onFocusIn === "function") document.removeEventListener("focusin", onFocusIn);
    if (typeof onClick === "function") document.removeEventListener("click", onClick);
    if (typeof onInput === "function") document.removeEventListener("input", onInput, { passive: true });
    if (typeof onMouseDown === "function") document.removeEventListener("mousedown", onMouseDown);
    if (typeof onKeyDown === "function") document.removeEventListener("keydown", onKeyDown);
    if (typeof onSubmit === "function") document.removeEventListener("submit", onSubmit, true);
    if (typeof onKeydownSubmit === "function") document.removeEventListener("keydown", onKeydownSubmit, true);
    if (typeof onClickSubmit === "function") document.removeEventListener("click", onClickSubmit, true);
    if (typeof updatePopupPosition === "function") {
      window.removeEventListener("scroll", updatePopupPosition);
      window.removeEventListener("resize", updatePopupPosition);
    }
    if (typeof onWindowFocus === "function") {
      window.removeEventListener("focus", onWindowFocus);
    }
  } catch (_) {}

  try {
    if (typeof isPopupVisible !== "undefined" && isPopupVisible && typeof hidePopup === "function") {
      hidePopup();
    }
    if (typeof hostEl !== "undefined" && hostEl?.parentNode) {
      hostEl.remove();
    }
    if (typeof saveBannerContainer !== "undefined" && saveBannerContainer?.parentNode) {
      saveBannerContainer.remove();
    }
  } catch (_) {}
}

async function safeSendMessage(msg, retries = 1) {
  if (!isExtensionValid()) {
    cleanupOrphaned();
    return null;
  }
  try {
    const promise = chrome.runtime.sendMessage(msg);
    if (!promise || typeof promise.then !== "function") {
      return null;
    }
    return await promise;
  } catch (err) {
    const errMsg = String(err?.message || "");
    // Se a extensão foi recarregada em chrome://extensions, o script antigo da aba é invalidado.
    if (errMsg.includes("Extension context invalidated") || !isExtensionValid()) {
      cleanupOrphaned();
      return null;
    }
    // Se o service worker estiver acordando do modo inativo no MV3, tenta mais uma vez
    if (retries > 0 && (errMsg.includes("Receiving end does not exist") || errMsg.includes("closed before a response"))) {
      await new Promise((r) => setTimeout(r, 200));
      return await safeSendMessage(msg, retries - 1);
    }
    return null;
  }
}

function visible(el) {
  if (!el || el.disabled || el.readOnly) return false;
  const st = window.getComputedStyle(el);
  return st.display !== "none" && st.visibility !== "hidden" && el.offsetParent !== null;
}

function findUsernameField(pw) {
  const form = pw?.closest?.("form");
  const scope = form || document;
  const selectors = [
    'input[autocomplete="username"]',
    'input[autocomplete="email"]',
    'input[type="email"]',
    'input[name*="user" i]',
    'input[name*="login" i]',
    'input[name*="email" i]',
    'input[id*="user" i]',
    'input[id*="login" i]',
    'input[id*="email" i]',
  ];
  for (const sel of selectors) {
    const el = scope.querySelector(sel);
    if (visible(el) && el !== pw) return el;
  }
  const inputs = [...scope.querySelectorAll("input")].filter(visible);
  const pwIdx = inputs.indexOf(pw);
  for (let i = pwIdx - 1; i >= 0; i--) {
    const t = (inputs[i].type || "text").toLowerCase();
    if (t === "text" || t === "email" || t === "") return inputs[i];
  }
  return null;
}

function findPasswordField() {
  const pws = [...document.querySelectorAll('input[type="password"]')].filter(visible);
  return pws[0] || null;
}

function findOTPField() {
  const selectors = [
    'input[autocomplete="one-time-code"]',
    'input[name*="otp" i]',
    'input[name*="totp" i]',
    'input[name*="code" i]',
    'input[name*="token" i]',
    'input[id*="otp" i]',
    'input[id*="totp" i]',
    'input[id*="code" i]',
    'input[inputmode="numeric"]',
  ];
  for (const sel of selectors) {
    const el = document.querySelector(sel);
    if (visible(el)) return el;
  }
  const inputs = [...document.querySelectorAll("input")].filter(visible);
  return inputs.find((el) => {
    const max = el.getAttribute("maxlength");
    return max === "6" || max === "8";
  });
}

function setValue(el, value) {
  if (!el) return;
  el.focus();
  el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function fillCredential(cred, currentInput = null) {
  let pw = null;
  let user = null;

  if (currentInput && currentInput.type === "password") {
    pw = currentInput;
    user = findUsernameField(pw);
  } else if (currentInput && isUsernameInput(currentInput)) {
    user = currentInput;
    pw = findPasswordField();
  } else {
    pw = findPasswordField();
    if (pw) user = findUsernameField(pw);
    else user = document.querySelector('input[autocomplete="username"], input[type="email"]');
  }

  if (user && cred.username) {
    setValue(user, cred.username);
  }
  if (pw && cred.password) {
    setValue(pw, cred.password);
  }

  if (cred.hasTotp) {
    const otp = findOTPField();
    try {
      const res = await safeSendMessage({
        type: "totp",
        itemId: cred.itemId,
        accountIndex: cred.accountIndex,
      });
      if (res?.ok && res.code) {
        if (otp) {
          setValue(otp, res.code);
        } else {
          try {
            await navigator.clipboard.writeText(res.code);
          } catch (_) {}
        }
      }
    } catch (_) {}
  }
}

function isPasswordInput(el) {
  return el instanceof HTMLInputElement && el.type === "password" && visible(el);
}

function isUsernameInput(el) {
  if (!(el instanceof HTMLInputElement) || !visible(el)) return false;
  const t = (el.type || "text").toLowerCase();
  if (t !== "text" && t !== "email" && t !== "") return false;
  if (el.autocomplete === "username" || el.autocomplete === "email") return true;
  const nameOrId = ((el.name || "") + " " + (el.id || "")).toLowerCase();
  if (nameOrId.includes("user") || nameOrId.includes("login") || nameOrId.includes("email")) return true;
  const form = el.closest("form");
  if (form && form.querySelector('input[type="password"]')) return true;
  return false;
}

// ----------------- Popup Inline (Shadow DOM) -----------------
let hostEl = null;
let shadowRoot = null;
let popupContainer = null;
let saveBannerContainer = null;
let activeTargetInput = null;
let isPopupVisible = false;

function ensurePopupDOM() {
  if (hostEl && shadowRoot && popupContainer && saveBannerContainer) return;

  hostEl = document.createElement("div");
  hostEl.id = "localpass-inline-host";
  hostEl.style.cssText = "position:absolute;top:0;left:0;width:0;height:0;z-index:2147483647;pointer-events:none;";
  shadowRoot = hostEl.attachShadow({ mode: "open" });

  const style = document.createElement("style");
  style.textContent = `
    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    .lp-dropdown {
      pointer-events: auto;
      position: absolute;
      width: 320px;
      max-width: calc(100vw - 24px);
      background: #111827;
      color: #f3f4f6;
      border: 1px solid #374151;
      border-radius: 12px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5), 0 2px 8px rgba(0, 0, 0, 0.3);
      padding: 12px;
      font-size: 13px;
      line-height: 1.4;
      z-index: 2147483647;
      animation: lp-fade-in 0.15s ease-out;
    }
    @keyframes lp-fade-in {
      from { opacity: 0; transform: translateY(-4px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .lp-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-bottom: 8px;
      margin-bottom: 8px;
      border-bottom: 1px solid #1f2937;
    }
    .lp-brand {
      display: flex;
      align-items: center;
      gap: 6px;
      font-weight: 600;
      font-size: 13px;
      color: #60a5fa;
    }
    .lp-brand svg {
      width: 16px;
      height: 16px;
      fill: currentColor;
    }
    .lp-badge-count {
      font-size: 11px;
      color: #9ca3af;
      margin-left: auto;
      margin-right: 8px;
    }
    .lp-close-btn {
      background: transparent;
      border: none;
      color: #9ca3af;
      cursor: pointer;
      font-size: 18px;
      line-height: 1;
      padding: 2px 6px;
      border-radius: 4px;
      transition: color 0.15s, background 0.15s;
    }
    .lp-close-btn:hover {
      color: #f3f4f6;
      background: #1f2937;
    }
    .lp-creds-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
      max-height: 220px;
      overflow-y: auto;
    }
    .lp-cred-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: #1f2937;
      border: 1px solid #374151;
      border-radius: 8px;
      padding: 8px 10px;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
      text-align: left;
      width: 100%;
    }
    .lp-cred-item:hover {
      background: #2563eb;
      border-color: #3b82f6;
    }
    .lp-cred-info {
      display: flex;
      flex-direction: column;
      gap: 2px;
      overflow: hidden;
      min-width: 0;
    }
    .lp-cred-title {
      font-weight: 600;
      color: #f9fafb;
      font-size: 13px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .lp-cred-user {
      font-size: 12px;
      color: #9ca3af;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .lp-cred-item:hover .lp-cred-user {
      color: #dbeafe;
    }
    .lp-badges {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-shrink: 0;
      margin-left: 6px;
    }
    .lp-badge {
      font-size: 10px;
      font-weight: 600;
      padding: 2px 5px;
      border-radius: 4px;
      text-transform: uppercase;
    }
    .lp-badge-totp {
      background: #8b5cf6;
      color: #ffffff;
    }
    .lp-badge-key {
      background: #374151;
      color: #d1d5db;
    }
    .lp-cred-item:hover .lp-badge-key {
      background: #1d4ed8;
      color: #ffffff;
    }
    /* Unlock box */
    .lp-unlock-box {
      padding: 4px 0;
    }
    .lp-unlock-title {
      font-size: 12px;
      color: #9ca3af;
      margin-bottom: 8px;
    }
    .lp-unlock-form {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .lp-unlock-row {
      display: flex;
      gap: 6px;
    }
    .lp-input {
      flex: 1;
      background: #1f2937;
      border: 1px solid #374151;
      border-radius: 6px;
      color: #f9fafb;
      padding: 7px 10px;
      font-size: 13px;
      outline: none;
    }
    .lp-input:focus {
      border-color: #3b82f6;
      box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.3);
    }
    .lp-btn {
      background: #2563eb;
      color: white;
      border: none;
      border-radius: 6px;
      padding: 7px 12px;
      font-weight: 500;
      font-size: 12px;
      cursor: pointer;
      white-space: nowrap;
      transition: background 0.15s;
    }
    .lp-btn:hover {
      background: #1d4ed8;
    }
    .lp-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .lp-error {
      color: #ef4444;
      font-size: 11px;
      margin-top: 4px;
    }
    .lp-empty {
      color: #9ca3af;
      text-align: center;
      padding: 14px 8px;
      font-size: 12px;
      line-height: 1.5;
    }
    .lp-loading {
      color: #9ca3af;
      text-align: center;
      padding: 12px;
      font-size: 12px;
    }
    /* Banner de salvar senha / desbloquear */
    .lp-banner {
      pointer-events: auto;
      position: fixed;
      top: 16px;
      right: 16px;
      width: 340px;
      max-width: calc(100vw - 32px);
      background: #111827;
      color: #f3f4f6;
      border: 1px solid #374151;
      border-radius: 12px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5), 0 2px 8px rgba(0, 0, 0, 0.3);
      padding: 14px;
      font-size: 13px;
      line-height: 1.4;
      z-index: 2147483647;
      animation: lp-banner-in 0.2s ease-out;
    }
    @keyframes lp-banner-in {
      from { opacity: 0; transform: translateY(-10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .lp-banner-body {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .lp-banner-desc {
      color: #d1d5db;
      font-size: 13px;
    }
    .lp-banner-desc strong {
      color: #f9fafb;
    }
    .lp-banner-actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      margin-top: 4px;
    }
    .lp-btn-secondary {
      background: #374151;
      color: #e5e7eb;
    }
    .lp-btn-secondary:hover {
      background: #4b5563;
    }
  `;

  shadowRoot.appendChild(style);
  popupContainer = document.createElement("div");
  popupContainer.className = "lp-dropdown";
  popupContainer.style.display = "none";
  shadowRoot.appendChild(popupContainer);

  saveBannerContainer = document.createElement("div");
  saveBannerContainer.className = "lp-banner";
  saveBannerContainer.style.display = "none";
  shadowRoot.appendChild(saveBannerContainer);

  document.documentElement.appendChild(hostEl);
}

function updatePopupPosition() {
  if (!isPopupVisible || !activeTargetInput || !popupContainer) return;
  const rect = activeTargetInput.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) {
    hidePopup();
    return;
  }

  const scrollX = window.pageXOffset || document.documentElement.scrollLeft;
  const scrollY = window.pageYOffset || document.documentElement.scrollTop;

  const popupWidth = 320;
  let left = rect.left + scrollX;
  if (left + popupWidth > window.innerWidth + scrollX - 12) {
    left = window.innerWidth + scrollX - popupWidth - 12;
  }
  if (left < scrollX + 12) {
    left = scrollX + 12;
  }

  const popupHeight = popupContainer.offsetHeight || 160;
  const spaceBelow = window.innerHeight - rect.bottom;
  let top = rect.bottom + scrollY + 6;

  // Se não houver espaço embaixo, inverte para cima do input
  if (spaceBelow < popupHeight && rect.top > popupHeight) {
    top = rect.top + scrollY - popupHeight - 6;
  }

  popupContainer.style.left = `${left}px`;
  popupContainer.style.top = `${top}px`;
}

function hidePopup() {
  if (popupContainer) {
    popupContainer.style.display = "none";
  }
  isPopupVisible = false;
  activeTargetInput = null;
}

function hideSaveBanner() {
  if (saveBannerContainer) {
    saveBannerContainer.style.display = "none";
  }
}

const logoSvg = `<svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 6c1.66 0 3 1.34 3 3 0 1.13-.63 2.11-1.56 2.62V15c0 .55-.45 1-1 1h-1c-.55 0-1-.45-1-1v-2.38c-.93-.51-1.56-1.49-1.56-2.62 0-1.66 1.34-3 3-3z"/></svg>`;

function renderLoadingView() {
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";
  const loadingText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.loading") : "Loading credentials…";
  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>LocalPass</span>
      </div>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-loading">${escapeHtml(loadingText)}</div>
  `;
  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;
  updatePopupPosition();
}

function renderOfflineView() {
  const title = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.offline_title") : "LocalPass Offline";
  const msg = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.offline_msg") : "LocalPass is not responding.";
  const hint = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.offline_hint") : "Make sure the app is running at 127.0.0.1:17890";
  const retryText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.retry") : "Try again";
  const openText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.open_app") : "Open LocalPass";
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";

  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>${escapeHtml(title)}</span>
      </div>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-empty" style="text-align:center;">
      <div>${escapeHtml(msg)}</div>
      <div style="font-size:11px;color:#6b7280;margin:6px 0 10px 0;">
        ${hint}
      </div>
      <div style="display:flex;gap:6px;justify-content:center;margin-top:4px;">
        <button type="button" class="lp-btn" id="lp-retry-btn" style="padding:6px 12px;font-size:12px;">
          ${escapeHtml(retryText)}
        </button>
        <a href="http://127.0.0.1:17890" target="_blank" rel="noopener noreferrer" class="lp-btn" style="padding:6px 12px;font-size:12px;background:#4b5563;text-decoration:none;display:inline-flex;align-items:center;">
          ${escapeHtml(openText)}
        </a>
      </div>
    </div>
  `;
  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;
  const retryBtn = popupContainer.querySelector("#lp-retry-btn");
  if (retryBtn) {
    retryBtn.onclick = (e) => {
      e.stopPropagation();
      loadAndShowCredentials();
    };
  }
  updatePopupPosition();
}

function renderReloadPageNotice() {
  const title = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.extension_updated") : "Extension was updated.";
  const btnText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.reload_page_btn") : "Reload page (F5)";
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";

  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>LocalPass</span>
      </div>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-empty" style="text-align:center;">
      ${escapeHtml(title)}<br>
      <button type="button" class="lp-btn" id="lp-reload-page-btn" style="margin-top:8px;padding:6px 12px;font-size:12px;">
        ${escapeHtml(btnText)}
      </button>
    </div>
  `;
  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;
  const btn = popupContainer.querySelector("#lp-reload-page-btn");
  if (btn) btn.onclick = () => location.reload();
  updatePopupPosition();
}

async function openLocalPassLogin() {
  hidePopup();
  hideSaveBanner();
  try {
    const res = await safeSendMessage({ type: "openActionPopup" });
    if (!res?.ok && !res?.tabOpened) {
      window.open("http://127.0.0.1:17890", "_blank", "noopener,noreferrer");
    }
  } catch (_) {
    window.open("http://127.0.0.1:17890", "_blank", "noopener,noreferrer");
  }
}

function renderLockedView() {
  const badgeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.locked_badge") : "LocalPass • Locked";
  const unlockPrompt = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.unlock_prompt") : "Sign in to LocalPass to access your credentials:";
  const unlockBtnText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.unlock_btn") : "Entrar";
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";

  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>${escapeHtml(badgeTitle)}</span>
      </div>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-unlock-box" style="text-align:center;padding:8px 4px 4px 4px;">
      <div class="lp-unlock-title" style="margin-bottom:12px;font-size:12px;color:#9ca3af;line-height:1.4;">${escapeHtml(unlockPrompt)}</div>
      <button type="button" class="lp-btn" id="lp-inline-unlock-submit" style="width:100%;padding:8px 14px;font-size:13px;display:flex;align-items:center;justify-content:center;gap:6px;">
        <svg viewBox="0 0 24 24" style="width:14px;height:14px;fill:currentColor;"><path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z"/></svg>
        <span>${escapeHtml(unlockBtnText)}</span>
      </button>
    </div>
  `;

  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;
  const submitBtn = popupContainer.querySelector("#lp-inline-unlock-submit");
  if (submitBtn) {
    submitBtn.onclick = async () => {
      await openLocalPassLogin();
    };
  }

  updatePopupPosition();
}

function renderCredsView(creds) {
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";
  const countText = creds.length === 1
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.account_single") : "1 account")
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.accounts_count", creds.length) : `${creds.length} accounts`);
  const badgePass = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.badge_password") : "Password";
  const defaultAccount = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.account_title_default") : "Account";

  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>LocalPass</span>
      </div>
      <span class="lp-badge-count">${escapeHtml(countText)}</span>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-creds-list">
      ${creds
        .map(
          (c, i) => `
        <div class="lp-cred-item" data-idx="${i}">
          <div class="lp-cred-info">
            <span class="lp-cred-title">${escapeHtml(c.label || c.username || defaultAccount)}</span>
            ${c.username ? `<span class="lp-cred-user">${escapeHtml(c.username)}</span>` : ""}
          </div>
          <div class="lp-badges">
            ${c.password ? `<span class="lp-badge lp-badge-key">${escapeHtml(badgePass)}</span>` : ""}
            ${c.hasTotp ? `<span class="lp-badge lp-badge-totp">2FA</span>` : ""}
          </div>
        </div>
      `
        )
        .join("")}
    </div>
  `;

  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;

  popupContainer.querySelectorAll(".lp-cred-item").forEach((item) => {
    item.onclick = async () => {
      const idx = Number(item.dataset.idx);
      const cred = creds[idx];
      if (cred) {
        await fillCredential(cred, activeTargetInput);
      }
      hidePopup();
    };
  });

  updatePopupPosition();
}

function renderEmptyView() {
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";
  const noCreds = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.no_credentials") : "No credentials saved for this site.";
  const iconHint = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.use_icon_hint") : "Use the extension icon to save a new login.";

  popupContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>LocalPass</span>
      </div>
      <button class="lp-close-btn" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-empty">
      ${escapeHtml(noCreds)}<br>
      <span style="font-size:11px;color:#6b7280;margin-top:4px;display:inline-block;">
        ${escapeHtml(iconHint)}
      </span>
    </div>
  `;
  popupContainer.querySelector(".lp-close-btn").onclick = hidePopup;
  updatePopupPosition();
}

async function loadAndShowCredentials() {
  renderLoadingView();
  try {
    const res = await safeSendMessage({ type: "match", url: location.href });
    if (!res) {
      if (!isExtensionValid()) {
        renderReloadPageNotice();
        return;
      }
      renderOfflineView();
      return;
    }
    if (res.offline) {
      renderOfflineView();
      return;
    }
    if (
      res.locked ||
      String(res.error || "").includes("401") ||
      String(res.error || "").includes("bloqueado") ||
      String(res.error || "").includes("conectada")
    ) {
      renderLockedView();
      return;
    }
    if (res.ok && Array.isArray(res.creds)) {
      if (res.creds.length > 0) {
        renderCredsView(res.creds);
      } else {
        renderEmptyView();
      }
      return;
    }
    renderEmptyView();
  } catch (_) {
    renderOfflineView();
  }
}

function showPopupForInput(input) {
  if (activeTargetInput === input && isPopupVisible) {
    updatePopupPosition();
    return;
  }
  activeTargetInput = input;
  ensurePopupDOM();
  isPopupVisible = true;
  popupContainer.style.display = "block";
  loadAndShowCredentials();
}

// Notifica background para checar e exibir badge no ícone da extensão
let badgeCheckTimer = null;
function notifyBadgeCheck() {
  if (!isExtensionValid()) return;
  if (badgeCheckTimer) return;
  badgeCheckTimer = setTimeout(() => {
    badgeCheckTimer = null;
    if (!isExtensionValid()) return;
    safeSendMessage({ type: "badgeCheck", url: location.href }).catch(() => {});
  }, 200);
}

// Listeners globais na página (definidos nominalmente para permitir remoção no cleanupOrphaned)
let lastFocusedTargetInput = null;

function onFocusIn(e) {
  if (!isExtensionValid()) return;
  const el = e.target;
  if (isPasswordInput(el) || isUsernameInput(el)) {
    lastFocusedTargetInput = el;
    showPopupForInput(el);
  }
  notifyBadgeCheck();
}

function onClick(e) {
  if (!isExtensionValid()) return;
  const el = e.target;
  if (isPasswordInput(el) || isUsernameInput(el)) {
    lastFocusedTargetInput = el;
    showPopupForInput(el);
  }
}

function onInput() {
  if (!isExtensionValid()) return;
  notifyBadgeCheck();
}

function onMouseDown(e) {
  if (!isExtensionValid() || !isPopupVisible) return;
  const path = e.composedPath();
  if (path.includes(hostEl) || e.target === activeTargetInput) {
    return;
  }
  hidePopup();
}

function onKeyDown(e) {
  if (!isExtensionValid()) return;
  if (e.key === "Escape") {
    if (isPopupVisible) hidePopup();
    hideSaveBanner();
  }
}

function onWindowFocus() {
  if (!isExtensionValid()) return;
  notifyBadgeCheck();
  if (lastFocusedTargetInput && document.contains(lastFocusedTargetInput)) {
    if (document.activeElement === lastFocusedTargetInput || isPopupVisible) {
      loadAndShowCredentials();
    }
  }
}

document.addEventListener("focusin", onFocusIn);
document.addEventListener("click", onClick);
document.addEventListener("input", onInput, { passive: true });
document.addEventListener("mousedown", onMouseDown);
document.addEventListener("keydown", onKeyDown);
window.addEventListener("focus", onWindowFocus);

// Recarrega credenciais se o cofre for desbloqueado enquanto a página está aberta
try {
  if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (!isExtensionValid()) return;
      if (area === "local" && (changes.token || changes.baseUrl)) {
        notifyBadgeCheck();
        if (isPopupVisible && activeTargetInput) {
          loadAndShowCredentials();
        }
      }
    });
  }
} catch (_) {}

// ----------------- Banner de Salvar / Desbloquear Login -----------------

function showSaveBannerUnlock(cred) {
  ensurePopupDOM();
  const desc = cred?.password
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.banner_unlock_desc_save") : "Sign in to LocalPass to verify if this login is already saved:")
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.banner_unlock_desc_view") : "Sign in to LocalPass to access your credentials:");
  const badgeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.locked_badge") : "LocalPass • Locked";
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";
  const btnUnlock = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.unlock_btn") : "Entrar";
  const notNowText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.not_now") : "Not now";

  saveBannerContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>${escapeHtml(badgeTitle)}</span>
      </div>
      <button class="lp-close-btn" id="lp-banner-unlock-close" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-banner-body">
      <div class="lp-banner-desc">${escapeHtml(desc)}</div>
      <div class="lp-banner-actions">
        <button type="button" class="lp-btn lp-btn-secondary" id="lp-banner-unlock-cancel">${escapeHtml(notNowText)}</button>
        <button type="button" class="lp-btn" id="lp-banner-unlock-btn" style="display:inline-flex;align-items:center;gap:6px;">
          <svg viewBox="0 0 24 24" style="width:14px;height:14px;fill:currentColor;"><path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z"/></svg>
          <span>${escapeHtml(btnUnlock)}</span>
        </button>
      </div>
    </div>
  `;

  saveBannerContainer.style.display = "block";
  saveBannerContainer.querySelector("#lp-banner-unlock-close").onclick = hideSaveBanner;
  saveBannerContainer.querySelector("#lp-banner-unlock-cancel").onclick = hideSaveBanner;

  const btn = saveBannerContainer.querySelector("#lp-banner-unlock-btn");
  if (btn) {
    btn.onclick = async () => {
      await openLocalPassLogin();
    };
  }
}

function showSaveBannerSave(cred, isUpdate = false) {
  ensurePopupDOM();
  const thisAccount = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.this_account") : "this account";
  const userStr = escapeHtml(cred.username || thisAccount);
  const desc = isUpdate
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.banner_update_prompt", userStr) : `Update password for <strong>${userStr}</strong> in LocalPass?`)
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.banner_save_prompt", userStr) : `Save login for <strong>${userStr}</strong> in LocalPass?`);

  const btnText = isUpdate
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.btn_update") : "Update")
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.btn_save") : "Save");
  const notNowText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.not_now") : "Not now";
  const closeTitle = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.close_title") : "Close";
  const progressText = isUpdate
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.updating") : "Updating…")
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.saving") : "Saving…");
  const successText = isUpdate
    ? (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.success_updated") : "Password updated successfully!")
    : (typeof ExtI18n !== "undefined" ? ExtI18n.t("content.success_saved") : "Credential saved successfully!");
  const saveErrText = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.save_error") : "Failed to save credential";

  saveBannerContainer.innerHTML = `
    <div class="lp-header">
      <div class="lp-brand">
        ${logoSvg}
        <span>LocalPass</span>
      </div>
      <button class="lp-close-btn" id="lp-banner-save-close" title="${escapeHtml(closeTitle)}">&times;</button>
    </div>
    <div class="lp-banner-body">
      <div class="lp-banner-desc">${desc}</div>
      <div class="lp-banner-actions">
        <button type="button" class="lp-btn lp-btn-secondary" id="lp-banner-cancel">${escapeHtml(notNowText)}</button>
        <button type="button" class="lp-btn" id="lp-banner-save-btn">${escapeHtml(btnText)}</button>
      </div>
    </div>
  `;

  saveBannerContainer.style.display = "block";
  saveBannerContainer.querySelector("#lp-banner-save-close").onclick = hideSaveBanner;
  saveBannerContainer.querySelector("#lp-banner-cancel").onclick = hideSaveBanner;

  const saveBtn = saveBannerContainer.querySelector("#lp-banner-save-btn");
  saveBtn.onclick = async () => {
    saveBtn.disabled = true;
    saveBtn.textContent = progressText;

    const res = await safeSendMessage({
      type: "saveCredential",
      url: cred.url,
      domain: cred.domain,
      username: cred.username,
      password: cred.password,
      label: cred.domain || cred.username || "Login",
    });

    if (res?.ok) {
      saveBannerContainer.querySelector(".lp-banner-body").innerHTML = `
        <div class="lp-banner-desc" style="color:#10b981;font-weight:600;">
          ✓ ${escapeHtml(successText)}
        </div>
      `;
      setTimeout(hideSaveBanner, 1500);
    } else {
      saveBtn.disabled = false;
      saveBtn.textContent = btnText;
      alert(res?.error || saveErrText);
    }
  };
}

async function checkAndPromptPendingLogin(cred) {
  if (!cred || !cred.password) return;

  try {
    const res = await safeSendMessage({
      type: "checkCredentialExists",
      url: cred.url || location.href,
      username: cred.username,
      password: cred.password,
    });

    if (!res || res.offline) {
      return;
    }

    if (res.locked) {
      // Se não estiver logado, oferece entrar pra checar
      showSaveBannerUnlock(cred);
      return;
    }

    if (res.exists && res.samePassword) {
      // Regra: "se já existir nem mostre o banner"
      return;
    }

    const isUpdate = Boolean(res.exists && !res.samePassword);
    showSaveBannerSave(cred, isUpdate);
  } catch (_) {}
}

function extractFormCredentials(form) {
  const scope = form || document;
  const pwInputs = [...scope.querySelectorAll('input[type="password"]')].filter(visible);
  if (pwInputs.length === 0) return null;

  // Se houver campo de nova senha, usa ele preferencialmente
  let pw = pwInputs.find((el) => (el.autocomplete || "").toLowerCase().includes("new")) || pwInputs[pwInputs.length - 1];
  if (!pw || !pw.value) {
    pw = pwInputs.find((el) => el.value) || null;
  }
  if (!pw || !pw.value) return null;

  const user = findUsernameField(pw);
  const username = user && user.value ? user.value.trim() : "";
  const password = pw.value;
  const domainHost = location.hostname.replace(/^www\./, "").toLowerCase();

  return {
    url: location.href,
    domain: domainHost,
    username,
    password,
  };
}

let lastSubmittedCred = null;
let lastSubmittedTime = 0;

let pendingPromptTimer = null;

function handleLoginSubmission(cred) {
  if (!cred || !cred.password) return;
  const now = Date.now();
  if (
    lastSubmittedCred &&
    lastSubmittedCred.password === cred.password &&
    lastSubmittedCred.username === cred.username &&
    now - lastSubmittedTime < 1500
  ) {
    return;
  }
  lastSubmittedCred = cred;
  lastSubmittedTime = now;

  try {
    sessionStorage.setItem("__lp_pending_login__", JSON.stringify({ ...cred, ts: now }));
  } catch (_) {}
  safeSendMessage({ type: "setPendingLogin", cred }).catch(() => {});

  // Em SPAs ou submissões via AJAX que não recarregam a página, processa após breve delay
  if (pendingPromptTimer) clearTimeout(pendingPromptTimer);
  pendingPromptTimer = setTimeout(() => {
    pendingPromptTimer = null;
    if (!isExtensionValid()) return;
    checkAndPromptPendingLogin(cred);
  }, 800);
}

// Escuta submit de formulário
function onSubmit(e) {
  if (!isExtensionValid()) return;
  const cred = extractFormCredentials(e.target);
  if (cred) handleLoginSubmission(cred);
}

// Escuta Enter em campo de senha
function onKeydownSubmit(e) {
  if (!isExtensionValid()) return;
  if (e.key === "Enter" && isPasswordInput(e.target)) {
    const form = e.target.closest("form");
    const cred = extractFormCredentials(form);
    if (cred) handleLoginSubmission(cred);
  }
}

// Escuta clique em botões de login/submit
function onClickSubmit(e) {
  if (!isExtensionValid()) return;
  const el = e.target.closest?.("button, input[type='submit'], [role='button']");
  if (!el) return;
  const isSubmitBtn = el.type === "submit" || /login|entrar|acessar|sign\s*in/i.test(el.innerText || el.value || "");
  if (isSubmitBtn) {
    const form = el.closest?.("form");
    const cred = extractFormCredentials(form);
    if (cred) handleLoginSubmission(cred);
  }
}

document.addEventListener("submit", onSubmit, true);
document.addEventListener("keydown", onKeydownSubmit, true);
document.addEventListener("click", onClickSubmit, true);

// Ao carregar a página: checa se veio de um redirect de login
async function checkPendingLoginOnLoad() {
  if (!isExtensionValid()) return;
  let candidate = null;
  try {
    const raw = sessionStorage.getItem("__lp_pending_login__");
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Date.now() - parsed.ts < 30000) {
        candidate = parsed;
      }
      sessionStorage.removeItem("__lp_pending_login__");
    }
  } catch (_) {}

  if (!candidate && isExtensionValid()) {
    try {
      const res = await safeSendMessage({ type: "getPendingLogin" });
      if (res?.ok && res.pending) {
        candidate = res.pending;
      }
    } catch (_) {}
  }

  if (candidate && isExtensionValid()) {
    safeSendMessage({ type: "clearPendingLogin" }).catch(() => {});
    checkAndPromptPendingLogin(candidate);
  }
}

checkPendingLoginOnLoad();

window.addEventListener("scroll", updatePopupPosition, { passive: true });
window.addEventListener("resize", updatePopupPosition, { passive: true });

// Inicializa verificação de badge na aba atual
notifyBadgeCheck();

// Suporte a mensagens do popup da extensão
try {
  if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _s, sendResponse) => {
      if (!isExtensionValid()) return;
      const safeSend = (payload) => {
        try {
          if (isExtensionValid()) sendResponse(payload);
        } catch (_) {}
      };

      if (msg.type === "fill") {
        (async () => {
          try {
            const res = await safeSendMessage({ type: "match", url: location.href });
            if (!res?.ok || !res.creds?.length) {
              const errNoCreds = typeof ExtI18n !== "undefined" ? ExtI18n.t("content.no_credentials") : "No credentials saved for this site";
              safeSend({ ok: false, error: res?.error || errNoCreds });
              return;
            }
            if (res.creds.length === 1) {
              await fillCredential(res.creds[0]);
              safeSend({ ok: true });
              return;
            }
            renderCredsView(res.creds);
            const pw = findPasswordField();
            if (pw) showPopupForInput(pw);
            safeSend({ ok: true, picker: true });
          } catch (_) {}
        })();
        return true;
      }
      if (msg.type === "fillCredential") {
        fillCredential(msg.cred)
          .then(() => safeSend({ ok: true }))
          .catch(() => {});
        return true;
      }
    });
  }
} catch (_) {}

// Inicialização de internacionalização no content script
if (typeof ExtI18n !== "undefined" && typeof ExtI18n.init === "function") {
  try {
    ExtI18n.init(() => {
      if (!isExtensionValid()) return;
      if (isPopupVisible && activeTargetInput) {
        loadAndShowCredentials();
      }
    });
    if (typeof ExtI18n.onLanguageChange === "function") {
      ExtI18n.onLanguageChange(() => {
        if (!isExtensionValid()) return;
        if (isPopupVisible && activeTargetInput) {
          loadAndShowCredentials();
        }
      });
    }
  } catch (_) {}
}
