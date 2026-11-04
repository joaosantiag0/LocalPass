ExtI18n.init((_effectiveLang, storedSetting) => {
  chrome.storage.local.get(["baseUrl", "lang"], (data) => {
    if (data.baseUrl) document.getElementById("baseUrl").value = data.baseUrl;
    document.getElementById("lang").value = data.lang || storedSetting || "auto";
  });
});

document.getElementById("save").onclick = () => {
  const baseUrl = document.getElementById("baseUrl").value.trim().replace(/\/$/, "");
  const lang = document.getElementById("lang").value;
  chrome.storage.local.set({ baseUrl, lang }, () => {
    ExtI18n.setLang(lang, () => {
      document.getElementById("msg").textContent = ExtI18n.t("options.saved");
      setTimeout(() => {
        document.getElementById("msg").textContent = "";
      }, 2500);
    });
  });
};
