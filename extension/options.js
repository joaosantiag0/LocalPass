ExtI18n.init((_effectiveLang, storedSetting) => {
  lpMigrateLegacy().catch(() => {});
  chrome.storage.local.get(["lang"], (data) => {
    document.getElementById("lang").value = data.lang || storedSetting || "auto";
  });
});

// Parear/desparear passa SEMPRE pelo service worker. A página de opções não
// abre a porta nativa: assim a sessão autenticada é a mesma do popup, o
// "esquecer pareamento" derruba a sessão na hora e não nasce um segundo
// dispositivo órfão.
async function lpSendBackground(msg) {
  try {
    return await chrome.runtime.sendMessage(msg);
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}

document.getElementById("pairBtn").onclick = async () => {
  const code = document.getElementById("pairCode").value.trim();
  const msg = document.getElementById("pairMsg");
  msg.textContent = "";
  const res = await lpSendBackground({ type: "pair", code });
  if (res?.ok) {
    document.getElementById("pairCode").value = "";
    msg.textContent = ExtI18n.t("pair.success");
    return;
  }
  msg.textContent = res?.error || ExtI18n.t("pair.error");
};

document.getElementById("unpairBtn").onclick = async () => {
  const msg = document.getElementById("pairMsg");
  const res = await lpSendBackground({ type: "unpair" });
  if (!res?.ok) {
    msg.textContent = res?.error || ExtI18n.t("pair.error");
    return;
  }
  document.getElementById("pairCode").value = "";
  msg.textContent = ExtI18n.t("options.unpaired");
};

document.getElementById("lang").addEventListener("change", (e) => {
  const lang = e.target.value;
  chrome.storage.local.set({ lang }, () => {
    ExtI18n.setLang(lang, () => {
      const msg = document.getElementById("msg");
      msg.textContent = ExtI18n.t("options.saved");
      setTimeout(() => {
        msg.textContent = "";
      }, 2500);
    });
  });
});
