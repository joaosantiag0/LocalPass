ExtI18n.init((_effectiveLang, storedSetting) => {
  lpMigrateLegacy().catch(() => {});
  chrome.storage.local.get(["lang"], (data) => {
    document.getElementById("lang").value = data.lang || storedSetting || "auto";
  });
});

document.getElementById("pairBtn").onclick = async () => {
  const code = document.getElementById("pairCode").value.trim();
  const msg = document.getElementById("pairMsg");
  msg.textContent = "";
  try {
    await lpNativePair(code);
    document.getElementById("pairCode").value = "";
    msg.textContent = ExtI18n.t("pair.success");
  } catch (e) {
    msg.textContent = e.message || ExtI18n.t("pair.error");
  }
};

document.getElementById("unpairBtn").onclick = async () => {
  await lpNativeUnpair();
  document.getElementById("pairMsg").textContent = ExtI18n.t("options.unpaired");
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
