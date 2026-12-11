// Content script mínimo do LocalPass.
// Não há UI injetada, match, TOTP, salvamento nem storage na página.
// O único caminho é receber um preenchimento autorizado do service worker,
// que por sua vez só o faz após gesto no popup da extensão.

(function () {
  "use strict";

  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.id) return;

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
    if (!el || value == null || value === "") return;
    el.focus();
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillAuthorized(msg) {
    if (location.protocol !== "https:") return false;
    if (msg.origin !== location.origin) return false;
    if (!msg.requestId) return false;

    const pw = findPasswordField();
    const user = pw ? findUsernameField(pw) : document.querySelector('input[autocomplete="username"], input[type="email"]');
    setValue(user, msg.username);
    setValue(pw, msg.password);
    if (msg.totpCode) {
      const otp = findOTPField();
      if (otp) setValue(otp, msg.totpCode);
    }
    return Boolean(user && msg.username) || Boolean(pw && msg.password) || Boolean(msg.totpCode);
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Só o próprio background da extensão pode ordenar preenchimento.
    if (!sender || sender.id !== chrome.runtime.id) return;
    if (msg?.type !== "fillCredential") return;

    const ok = fillAuthorized(msg);
    try {
      sendResponse({ ok });
    } catch (_) {}
    return true;
  });
})();
