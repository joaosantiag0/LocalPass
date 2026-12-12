// Content script mínimo do LocalPass.
// Não há UI injetada, match, TOTP, salvamento nem storage na página.
// O único caminho é receber um preenchimento autorizado do service worker,
// que por sua vez só o faz após gesto no popup da extensão.

(function () {
  "use strict";

  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.id) return;

  // Upgrade 0.1.x: a versão antiga gravava a senha pendente no sessionStorage
  // da própria página. Remove a chave legada em qualquer página.
  try {
    sessionStorage.removeItem("__lp_pending_login__");
  } catch (_) {}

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

  // Heurística restrita: só autocomplete="one-time-code" ou nomes/id com o
  // token isolado otp/totp/2fa. Nunca um input genérico de 6/8 dígitos nem
  // name*=code/token (cupom, busca, CEP etc.).
  function looksLikeOTP(el) {
    const autocomplete = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (autocomplete.split(/\s+/).includes("one-time-code")) return true;
    const token = /(^|[^a-z0-9])(otp|totp|2fa)([^a-z0-9]|$)/;
    const name = (el.getAttribute("name") || "").toLowerCase();
    const id = (el.getAttribute("id") || "").toLowerCase();
    return token.test(name) || token.test(id);
  }

  function findOTPField(user, pw) {
    const used = new Set([user, pw].filter(Boolean));
    const form = (pw && pw.closest("form")) || (user && user.closest("form"));
    // Prefere o mesmo formulário do login; só depois olha a página toda.
    const scopes = form ? [form, document] : [document];
    for (const scope of scopes) {
      const candidates = [...scope.querySelectorAll("input")].filter(
        (el) => visible(el) && !used.has(el)
      );
      const match = candidates.find(looksLikeOTP);
      if (match) return match;
    }
    return null;
  }

  function setValue(el, value) {
    if (!el || value == null || value === "") return;
    el.focus();
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillAuthorized(msg) {
    const result = { ok: false, filled: {}, missing: [] };
    if (location.protocol !== "https:") return result;
    // Só o frame principal: o background envia frameId 0 e a página não pode
    // mover o preenchimento para um iframe de terceiros.
    if (window.top !== window) return result;
    if (msg.origin !== location.origin) return result;
    if (!msg.requestId) return result;

    const pw = findPasswordField();
    const user = pw
      ? findUsernameField(pw)
      : document.querySelector('input[autocomplete="username"], input[type="email"]');

    if (msg.username) {
      if (user) {
        setValue(user, msg.username);
        result.filled.username = true;
      } else {
        result.missing.push("username");
      }
    }
    if (msg.password) {
      if (pw) {
        setValue(pw, msg.password);
        result.filled.password = true;
      } else {
        result.missing.push("password");
      }
    }
    if (msg.totpCode) {
      const otp = findOTPField(user, pw);
      if (otp) {
        setValue(otp, msg.totpCode);
        result.filled.totp = true;
      } else {
        result.missing.push("totp");
      }
    }
    result.ok = Boolean(
      result.filled.username || result.filled.password || result.filled.totp
    );
    return result;
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Só o próprio background da extensão pode ordenar preenchimento.
    if (!sender || sender.id !== chrome.runtime.id) return;
    if (msg?.type !== "fillCredential") return;

    let result = { ok: false, filled: {}, missing: [] };
    try {
      result = fillAuthorized(msg);
    } catch (_) {}
    try {
      sendResponse(result);
    } catch (_) {}
    return true;
  });
})();
