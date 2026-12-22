/**
 * LocalPass Extension — i18n module
 * English (default), Portuguese, Spanish
 * Supports automatic browser language detection and manual preference override.
 */

const EXT_TRANSLATIONS = {
  en: {
    // Offline view
    "offline.title": "LocalPass",
    "offline.msg": "Could not reach the LocalPass native host.",
    "offline.hint": "Start the app on your PC and click Try again.",
    "offline.retry": "Try again",
    "offline.open_browser": "Open LocalPass in browser",

    // Locked view
    "locked.title": "LocalPass",
    "locked.hint": "Enter master password to view vault.",
    "locked.placeholder": "Master password",
    "locked.unlock": "Unlock",
    "locked.failed": "Failed to unlock",

    // Main view
    "main.search_placeholder": "Search…",
    "main.new_login_title": "New login",
    "main.lock_title": "Lock",
    "main.empty": "No items.",
    "main.load_error": "Error loading",
    "main.tab_matching": "Logins for this tab:",
    "main.tab_other": "Logins for this domain ({0}):",
    "main.vault_header": "Vault",
    "main.btn_view": "View",
    "main.btn_fill": "Fill",
    "main.btn_copy_2fa": "Copy 2FA",
    "main.back": "← Back to list",

    // New Login view
    "new.title": "New login",
    "new.label": "Label / Identification",
    "new.label_placeholder": "E.g.: Personal, Work",
    "new.username": "Username",
    "new.password": "Password",
    "new.totp": "2FA — TOTP secret (Base32, optional)",
    "new.totp_placeholder": "Optional",
    "new.save": "Save",
    "new.cancel": "Cancel",
    "new.error_missing": "Open a website or enter a name",
    "new.error_save": "Failed to save login",

    // Detail Modal
    "detail.title": "Credential",
    "detail.user": "Username",
    "detail.pass": "Password",
    "detail.totp": "2FA Code",
    "detail.copy": "Copy",
    "detail.show": "Show",
    "detail.hide": "Hide",
    "detail.fill_page": "Fill page",
    "detail.edit": "Edit",
    "detail.add_totp": "+ Add 2FA",
    "detail.close": "Close",

    // Edit Site view
    "edit.title": "Edit site",
    "edit.site_title": "Site title",
    "edit.domain": "Domain",
    "edit.url": "URL",
    "edit.accounts": "Accounts",
    "edit.add_account": "+ Add account",
    "edit.account_n": "Account #{0}",
    "edit.remove_account": "Remove",
    "edit.acc_label": "Label / Identification",
    "edit.acc_label_placeholder": "E.g.: Personal, Work",
    "edit.username": "Username",
    "edit.password": "Password",
    "edit.totp": "2FA — TOTP secret (Base32)",
    "edit.totp_placeholder": "Base32 secret (e.g. JBSWY3DPEHPK3PXP)",
    "edit.totp_hint": "Paste the Base32 key or otpauth:// link provided by the site.",
    "edit.save": "Save changes",
    "edit.cancel": "Cancel",
    "edit.delete": "Delete site",
    "edit.delete_confirm": "Are you sure you want to delete this site?",
    "edit.error_save": "Failed to save changes",
    "edit.error_missing": "Site title or domain is required",
    "edit.show_pass": "Show",
    "edit.hide_pass": "Hide",
    "main.btn_edit": "Edit",
    "main.btn_edit_site": "Edit site",
    "main.add_account": "+ Add account",

    // Types
    "type.site": "Site",
    "type.password": "Password",
    "type.note": "Note",
    "type.totp": "2FA",

    // Errors & Alerts
    "err.open_http": "Open an http/https page to fill",
    "err.reload_page": "Reload the page and try again",
    "err.lock_failed_dashboard": "Could not lock on the server. Use the Lock button in the dashboard.",
    "err.no_fields": "No password, username or 2FA field was found on this page.",
    "fill.partial": "Partial fill: could not find a field for: {0}.",

    // Options Page & Popup header
    "options.title": "LocalPass — Extension",
    "options.desc": "The extension talks to LocalPass through the native host. No password or token is sent over HTTP.",
    "options.language": "Language / Idioma",
    "options.auto_detect": "🌐 Auto (Detect from browser)",
    "options.lang_en": "🇺🇸 English",
    "options.lang_pt": "🇧🇷 Português",
    "options.lang_es": "🇪🇸 Español",
    "options.server_url": "Server URL",
    "options.save": "Save",
    "options.saved": "Saved.",
    "options.unpair": "Forget pairing on this browser",
    "options.unpaired": "Pairing removed from this browser. Revoke it in the dashboard too if needed.",

    // Pairing (P0)
    "pair.title": "Pair extension",
    "pair.desc": "Open the LocalPass dashboard → Tools → Connect Chrome extension and enter the 8-digit code here. The code expires in 2 minutes and can be used once.",
    "pair.placeholder": "8-digit code",
    "pair.btn": "Pair",
    "pair.error": "Pairing failed",
    "pair.success": "Extension paired.",
    "main.no_matches": "No logins saved for this site.",
    "main.open_dashboard": "Open dashboard",
    "main.locked_hint": "The vault is locked. Unlock it to see logins.",
    "detail.open_dashboard": "Edit in dashboard",
    "detail.totp_hint": "2FA is filled together with the login.",
    "main.paired_as": "Paired",

    // Content Script (inline popup & banner)
    "content.offline_title": "LocalPass Offline",
    "content.offline_msg": "LocalPass is not responding.",
    "content.offline_hint": "Make sure the app is running at 127.0.0.1:17890",
    "content.retry": "Try again",
    "content.open_app": "Open LocalPass",
    "content.locked_badge": "LocalPass • Locked",
    "content.unlock_prompt": "Sign in to LocalPass to access your credentials:",
    "content.unlock_btn": "Sign in",
    "content.unlocking": "Unlocking…",
    "content.master_pw_placeholder": "Master password…",
    "content.wrong_password": "Incorrect password",
    "content.unlock_error": "Failed to unlock",
    "content.extension_updated": "Extension was updated.",
    "content.reload_page_btn": "Reload page (F5)",
    "content.no_credentials": "No credentials saved for this site.",
    "content.use_icon_hint": "Use the extension icon to save a new login.",
    "content.loading": "Loading credentials…",
    "content.accounts_count": "{0} accounts",
    "content.account_single": "1 account",
    "content.account_title_default": "Account",
    "content.badge_password": "Password",
    "content.close_title": "Close",
    "content.save_prompt": "Save to LocalPass?",
    "content.save_btn": "Save",
    "content.never_for_site": "Never for this site",
    "content.password_updated": "Password updated successfully!",
    "content.credential_saved": "Credential saved successfully!",
    "content.save_error": "Error saving credential",
    "content.enter_to_verify": "Log in to LocalPass to verify if this login is already saved:",
    "content.enter_to_access": "Log in to LocalPass to access your credentials:",
    "content.banner_unlock_desc_save": "Log in to LocalPass to verify if this login is already saved:",
    "content.banner_unlock_desc_view": "Log in to LocalPass to access your credentials:",
    "content.banner_update_prompt": "Update password for <strong>{0}</strong> in LocalPass?",
    "content.banner_save_prompt": "Save login for <strong>{0}</strong> in LocalPass?",
    "content.this_account": "this account",
    "content.btn_update": "Update",
    "content.updating": "Updating…",
    "content.saving": "Saving…",
    "content.not_now": "Not now",
    "content.success_saved": "Credential saved successfully!",
    "content.success_updated": "Password updated successfully!"
  },

  pt: {
    // Offline view
    "offline.title": "LocalPass",
    "offline.msg": "Não foi possível falar com o host nativo do LocalPass.",
    "offline.hint": "Inicie o app no PC e clique em Tentar de novo.",
    "offline.retry": "Tentar de novo",
    "offline.open_browser": "Abrir LocalPass no navegador",

    // Locked view
    "locked.title": "LocalPass",
    "locked.hint": "Digite a senha mestra para ver o cofre.",
    "locked.placeholder": "Senha mestra",
    "locked.unlock": "Desbloquear",
    "locked.failed": "Falha ao desbloquear",

    // Main view
    "main.search_placeholder": "Buscar…",
    "main.new_login_title": "Novo login",
    "main.lock_title": "Bloquear",
    "main.empty": "Nenhum item.",
    "main.load_error": "Erro ao carregar",
    "main.tab_matching": "Logins para esta aba:",
    "main.tab_other": "Logins para este domínio ({0}):",
    "main.vault_header": "Cofre",
    "main.btn_view": "Visualizar",
    "main.btn_fill": "Preencher",
    "main.btn_copy_2fa": "Copiar 2FA",
    "main.back": "← Voltar à lista",

    // New Login view
    "new.title": "Novo login",
    "new.label": "Nome / identificação",
    "new.label_placeholder": "Ex: Pessoal, Trabalho",
    "new.username": "Usuário",
    "new.password": "Senha",
    "new.totp": "2FA — segredo TOTP (Base32, opcional)",
    "new.totp_placeholder": "Opcional",
    "new.save": "Salvar",
    "new.cancel": "Cancelar",
    "new.error_missing": "Abra um site ou informe um nome",
    "new.error_save": "Falha ao salvar login",

    // Detail Modal
    "detail.title": "Credencial",
    "detail.user": "Usuário",
    "detail.pass": "Senha",
    "detail.totp": "Código 2FA",
    "detail.copy": "Copiar",
    "detail.show": "Mostrar",
    "detail.hide": "Ocultar",
    "detail.fill_page": "Preencher página",
    "detail.edit": "Editar",
    "detail.add_totp": "+ Cadastrar 2FA",
    "detail.close": "Fechar",

    // Edit Site view
    "edit.title": "Editar site",
    "edit.site_title": "Nome do site",
    "edit.domain": "Domínio",
    "edit.url": "URL",
    "edit.accounts": "Contas",
    "edit.add_account": "+ Adicionar conta",
    "edit.account_n": "Conta #{0}",
    "edit.remove_account": "Remover",
    "edit.acc_label": "Nome / identificação",
    "edit.acc_label_placeholder": "Ex: Pessoal, Trabalho",
    "edit.username": "Usuário",
    "edit.password": "Senha",
    "edit.totp": "2FA — Segredo TOTP (Base32)",
    "edit.totp_placeholder": "Segredo Base32 (ex: JBSWY3DPEHPK3PXP)",
    "edit.totp_hint": "Cole a chave Base32 ou link otpauth:// fornecido pelo site.",
    "edit.save": "Salvar alterações",
    "edit.cancel": "Cancelar",
    "edit.delete": "Excluir site",
    "edit.delete_confirm": "Tem certeza que deseja excluir este site?",
    "edit.error_save": "Falha ao salvar alterações",
    "edit.error_missing": "Nome do site ou domínio é obrigatório",
    "edit.show_pass": "Mostrar",
    "edit.hide_pass": "Ocultar",
    "main.btn_edit": "Editar",
    "main.btn_edit_site": "Editar site",
    "main.add_account": "+ Adicionar conta",

    // Types
    "type.site": "Site",
    "type.password": "Senha",
    "type.note": "Nota",
    "type.totp": "2FA",

    // Errors & Alerts
    "err.open_http": "Abra uma página http/https para preencher",
    "err.reload_page": "Recarregue a página e tente de novo",
    "err.lock_failed_dashboard": "Não foi possível bloquear no servidor. Use o botão Bloquear no dashboard.",
    "err.no_fields": "Nenhum campo de senha, usuário ou 2FA foi encontrado nesta página.",
    "fill.partial": "Preenchimento parcial: não encontrei campo de {0}.",

    // Options Page & Popup header
    "options.title": "LocalPass — extensão",
    "options.desc": "A extensão fala com o LocalPass pelo host nativo. Nenhuma senha ou token trafega por HTTP.",
    "options.language": "Idioma / Language",
    "options.auto_detect": "🌐 Automático (Detectar do navegador)",
    "options.lang_en": "🇺🇸 English",
    "options.lang_pt": "🇧🇷 Português",
    "options.lang_es": "🇪🇸 Español",
    "options.server_url": "URL do servidor",
    "options.save": "Salvar",
    "options.saved": "Salvo.",
    "options.unpair": "Esquecer pareamento neste navegador",
    "options.unpaired": "Pareamento removido deste navegador. Revogue também no dashboard se necessário.",

    // Pairing (P0)
    "pair.title": "Parear extensão",
    "pair.desc": "Abra o dashboard do LocalPass → Ferramentas → Conectar extensão Chrome e digite o código de 8 dígitos aqui. O código expira em 2 minutos e só pode ser usado uma vez.",
    "pair.placeholder": "Código de 8 dígitos",
    "pair.btn": "Parear",
    "pair.error": "Falha no pareamento",
    "pair.success": "Extensão pareada.",
    "main.no_matches": "Nenhum login salvo para este site.",
    "main.open_dashboard": "Abrir dashboard",
    "main.locked_hint": "O cofre está bloqueado. Desbloqueie para ver os logins.",
    "detail.open_dashboard": "Editar no dashboard",
    "detail.totp_hint": "O 2FA é preenchido junto com o login.",
    "main.paired_as": "Pareada",

    // Content Script (inline popup & banner)
    "content.offline_title": "LocalPass Offline",
    "content.offline_msg": "LocalPass não está respondendo.",
    "content.offline_hint": "Verifique se o app está aberto em 127.0.0.1:17890",
    "content.retry": "Tentar de novo",
    "content.open_app": "Abrir LocalPass",
    "content.locked_badge": "LocalPass • Bloqueado",
    "content.unlock_prompt": "Entre no LocalPass para acessar suas credenciais:",
    "content.unlock_btn": "Entrar",
    "content.unlocking": "Entrando…",
    "content.master_pw_placeholder": "Senha mestra…",
    "content.wrong_password": "Senha incorreta",
    "content.unlock_error": "Erro ao desbloquear",
    "content.extension_updated": "Extensão foi atualizada.",
    "content.reload_page_btn": "Atualizar página (F5)",
    "content.no_credentials": "Nenhuma credencial salva para este site.",
    "content.use_icon_hint": "Use o ícone da extensão para salvar um novo login.",
    "content.loading": "Carregando credenciais…",
    "content.accounts_count": "{0} contas",
    "content.account_single": "1 conta",
    "content.account_title_default": "Conta",
    "content.badge_password": "Senha",
    "content.close_title": "Fechar",
    "content.save_prompt": "Salvar no LocalPass?",
    "content.save_btn": "Salvar",
    "content.never_for_site": "Nunca para este site",
    "content.password_updated": "Senha atualizada com sucesso!",
    "content.credential_saved": "Credencial salva com sucesso!",
    "content.save_error": "Erro ao salvar credencial",
    "content.enter_to_verify": "Entre no LocalPass para verificar se este login já está no cofre:",
    "content.enter_to_access": "Entre no LocalPass para acessar suas credenciais:",
    "content.banner_unlock_desc_save": "Entre no LocalPass para verificar se este login já está no cofre:",
    "content.banner_unlock_desc_view": "Entre no LocalPass para acessar suas credenciais:",
    "content.banner_update_prompt": "Deseja atualizar a senha de <strong>{0}</strong> no LocalPass?",
    "content.banner_save_prompt": "Deseja salvar o login de <strong>{0}</strong> no LocalPass?",
    "content.this_account": "esta conta",
    "content.btn_update": "Atualizar",
    "content.updating": "Atualizando…",
    "content.saving": "Salvando…",
    "content.not_now": "Agora não",
    "content.success_saved": "Credencial salva com sucesso!",
    "content.success_updated": "Senha atualizada com sucesso!"
  },

  es: {
    // Offline view
    "offline.title": "LocalPass",
    "offline.msg": "No se pudo contactar con el host nativo de LocalPass.",
    "offline.hint": "Inicie la aplicación en la PC y haga clic en Intentar de nuevo.",
    "offline.retry": "Intentar de nuevo",
    "offline.open_browser": "Abrir LocalPass en el navegador",

    // Locked view
    "locked.title": "LocalPass",
    "locked.hint": "Ingrese la contraseña maestra para ver la bóveda.",
    "locked.placeholder": "Contraseña maestra",
    "locked.unlock": "Desbloquear",
    "locked.failed": "Error al desbloquear",

    // Main view
    "main.search_placeholder": "Buscar…",
    "main.new_login_title": "Nuevo inicio de sesión",
    "main.lock_title": "Bloquear",
    "main.empty": "Sin elementos.",
    "main.load_error": "Error al cargar",
    "main.tab_matching": "Inicios de sesión para esta pestaña:",
    "main.tab_other": "Inicios de sesión para este dominio ({0}):",
    "main.vault_header": "Bóveda",
    "main.btn_view": "Ver",
    "main.btn_fill": "Rellenar",
    "main.btn_copy_2fa": "Copiar 2FA",
    "main.back": "← Volver a la lista",

    // New Login view
    "new.title": "Nuevo inicio de sesión",
    "new.label": "Nombre / identificación",
    "new.label_placeholder": "Ej: Personal, Trabajo",
    "new.username": "Usuario",
    "new.password": "Contraseña",
    "new.totp": "2FA — secreto TOTP (Base32, opcional)",
    "new.totp_placeholder": "Opcional",
    "new.save": "Guardar",
    "new.cancel": "Cancelar",
    "new.error_missing": "Abra un sitio web o ingrese un nombre",
    "new.error_save": "Error al guardar inicio de sesión",

    // Detail Modal
    "detail.title": "Credencial",
    "detail.user": "Usuario",
    "detail.pass": "Contraseña",
    "detail.totp": "Código 2FA",
    "detail.copy": "Copiar",
    "detail.show": "Mostrar",
    "detail.hide": "Ocultar",
    "detail.fill_page": "Rellenar página",
    "detail.edit": "Editar",
    "detail.add_totp": "+ Añadir 2FA",
    "detail.close": "Cerrar",

    // Edit Site view
    "edit.title": "Editar sitio",
    "edit.site_title": "Nombre del sitio",
    "edit.domain": "Dominio",
    "edit.url": "URL",
    "edit.accounts": "Cuentas",
    "edit.add_account": "+ Añadir cuenta",
    "edit.account_n": "Cuenta #{0}",
    "edit.remove_account": "Eliminar",
    "edit.acc_label": "Nombre / identificación",
    "edit.acc_label_placeholder": "Ej: Personal, Trabajo",
    "edit.username": "Usuario",
    "edit.password": "Contraseña",
    "edit.totp": "2FA — Secreto TOTP (Base32)",
    "edit.totp_placeholder": "Secreto Base32 (ej: JBSWY3DPEHPK3PXP)",
    "edit.totp_hint": "Pegue la clave Base32 o enlace otpauth:// proporcionado por el sitio.",
    "edit.save": "Guardar cambios",
    "edit.cancel": "Cancelar",
    "edit.delete": "Eliminar sitio",
    "edit.delete_confirm": "¿Seguro que desea eliminar este sitio?",
    "edit.error_save": "Error al guardar cambios",
    "edit.error_missing": "El nombre del sitio o dominio es obligatorio",
    "edit.show_pass": "Mostrar",
    "edit.hide_pass": "Ocultar",
    "main.btn_edit": "Editar",
    "main.btn_edit_site": "Editar sitio",
    "main.add_account": "+ Añadir cuenta",

    // Types
    "type.site": "Sitio",
    "type.password": "Contraseña",
    "type.note": "Nota",
    "type.totp": "2FA",

    // Errors & Alerts
    "err.open_http": "Abra una página http/https para rellenar",
    "err.reload_page": "Recargue la página e intente de nuevo",
    "err.lock_failed_dashboard": "No se pudo bloquear en el servidor. Use el botón Bloquear en el dashboard.",
    "err.no_fields": "No se encontró ningún campo de contraseña, usuario o 2FA en esta página.",
    "fill.partial": "Relleno parcial: no se encontró un campo de {0}.",

    // Options Page & Popup header
    "options.title": "LocalPass — Extensión",
    "options.desc": "La extensión se comunica con LocalPass mediante el host nativo. Ninguna contraseña o token viaja por HTTP.",
    "options.language": "Idioma / Language",
    "options.auto_detect": "🌐 Automático (Detectar del navegador)",
    "options.lang_en": "🇺🇸 English",
    "options.lang_pt": "🇧🇷 Português",
    "options.lang_es": "🇪🇸 Español",
    "options.server_url": "URL del servidor",
    "options.save": "Guardar",
    "options.saved": "Guardado.",
    "options.unpair": "Olvidar emparejamiento en este navegador",
    "options.unpaired": "Emparejamiento eliminado de este navegador. Revócalo también en el dashboard si es necesario.",

    // Pairing (P0)
    "pair.title": "Emparejar extensión",
    "pair.desc": "Abra el dashboard de LocalPass → Herramientas → Conectar extensión de Chrome e ingrese el código de 8 dígitos aquí. El código expira en 2 minutos y solo se puede usar una vez.",
    "pair.placeholder": "Código de 8 dígitos",
    "pair.btn": "Emparejar",
    "pair.error": "Falló el emparejamiento",
    "pair.success": "Extensión emparejada.",
    "main.no_matches": "No hay inicios de sesión guardados para este sitio.",
    "main.open_dashboard": "Abrir dashboard",
    "main.locked_hint": "La bóveda está bloqueada. Desbloquéela para ver los inicios de sesión.",
    "detail.open_dashboard": "Editar en el dashboard",
    "detail.totp_hint": "El 2FA se rellena junto con el inicio de sesión.",
    "main.paired_as": "Emparejada",

    // Content Script (inline popup & banner)
    "content.offline_title": "LocalPass Desconectado",
    "content.offline_msg": "LocalPass no está respondiendo.",
    "content.offline_hint": "Verifique que la app esté abierta en 127.0.0.1:17890",
    "content.retry": "Intentar de nuevo",
    "content.open_app": "Abrir LocalPass",
    "content.locked_badge": "LocalPass • Bloqueado",
    "content.unlock_prompt": "Inicie sesión en LocalPass para acceder a sus credenciales:",
    "content.unlock_btn": "Entrar",
    "content.unlocking": "Entrando…",
    "content.master_pw_placeholder": "Contraseña maestra…",
    "content.wrong_password": "Contraseña incorrecta",
    "content.unlock_error": "Error al desbloquear",
    "content.extension_updated": "La extensión fue actualizada.",
    "content.reload_page_btn": "Recargar página (F5)",
    "content.no_credentials": "No hay credenciales guardadas para este sitio.",
    "content.use_icon_hint": "Use el icono de la extensión para guardar un nuevo inicio de sesión.",
    "content.loading": "Cargando credenciales…",
    "content.accounts_count": "{0} cuentas",
    "content.account_single": "1 cuenta",
    "content.account_title_default": "Cuenta",
    "content.badge_password": "Contraseña",
    "content.close_title": "Cerrar",
    "content.save_prompt": "¿Guardar en LocalPass?",
    "content.save_btn": "Guardar",
    "content.never_for_site": "Nunca para este sitio",
    "content.password_updated": "¡Contraseña actualizada con éxito!",
    "content.credential_saved": "¡Credencial guardada con éxito!",
    "content.save_error": "Error al guardar credencial",
    "content.enter_to_verify": "Inicie sesión en LocalPass para verificar si este inicio ya está guardado:",
    "content.enter_to_access": "Inicie sesión en LocalPass para acceder a sus credenciales:",
    "content.banner_unlock_desc_save": "Inicie sesión en LocalPass para verificar si este acceso ya está en la bóveda:",
    "content.banner_unlock_desc_view": "Inicie sesión en LocalPass para acceder a sus credenciales:",
    "content.banner_update_prompt": "¿Desea actualizar la contraseña de <strong>{0}</strong> en LocalPass?",
    "content.banner_save_prompt": "¿Desea guardar el login de <strong>{0}</strong> en LocalPass?",
    "content.this_account": "esta cuenta",
    "content.btn_update": "Actualizar",
    "content.updating": "Actualizando…",
    "content.saving": "Guardando…",
    "content.not_now": "Ahora no",
    "content.success_saved": "¡Credencial guardada con éxito!",
    "content.success_updated": "¡Contraseña actualizada con éxito!"
  }
};

let extStoredSetting = "auto";
let extEffectiveLang = "en";
const extListeners = [];

function detectBrowserLanguage() {
  let navLang = "";
  try {
    if (typeof chrome !== "undefined" && chrome.i18n?.getUILanguage) {
      navLang = chrome.i18n.getUILanguage();
    }
  } catch (_) {}

  if (!navLang && typeof navigator !== "undefined") {
    navLang = navigator.language || (navigator.languages && navigator.languages[0]) || "";
  }

  navLang = String(navLang || "").toLowerCase();
  if (navLang.startsWith("pt")) return "pt";
  if (navLang.startsWith("es")) return "es";
  return "en";
}

function resolveEffectiveLanguage(stored) {
  if (stored && EXT_TRANSLATIONS[stored]) {
    return stored;
  }
  return detectBrowserLanguage();
}

function extT(key, ...params) {
  const dict = EXT_TRANSLATIONS[extEffectiveLang] || EXT_TRANSLATIONS.en;
  let text = dict[key] !== undefined ? dict[key] : (EXT_TRANSLATIONS.en[key] || key);
  if (params && params.length > 0) {
    for (let i = 0; i < params.length; i++) {
      text = text.replace(new RegExp(`\\{${i}\\}`, "g"), params[i]);
    }
  }
  return text;
}

function applyExtI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.getAttribute("data-i18n");
    if (k) el.textContent = extT(k);
  });
  document.querySelectorAll("[data-i18n-html]").forEach((el) => {
    const k = el.getAttribute("data-i18n-html");
    if (k) el.innerHTML = extT(k);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const k = el.getAttribute("data-i18n-placeholder");
    if (k) el.placeholder = extT(k);
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const k = el.getAttribute("data-i18n-title");
    if (k) el.title = extT(k);
  });

  // Sync select element if present
  const select = document.getElementById("popup-lang-select") || document.getElementById("lang");
  if (select) {
    select.value = extStoredSetting;
  }
}

function initExtI18n(cb) {
  try {
    if (typeof chrome !== "undefined" && chrome.runtime?.id && chrome.storage?.local) {
      chrome.storage.local.get(["lang"], (data) => {
        try {
          if (typeof chrome === "undefined" || !chrome.runtime?.id) return;
          extStoredSetting = (data && data.lang) || "auto";
          extEffectiveLang = resolveEffectiveLanguage(extStoredSetting);
          applyExtI18n();
          if (cb) cb(extEffectiveLang, extStoredSetting);
          notifyListeners();
        } catch (_) {}
      });

      // Listen to changes from popup or options
      try {
        chrome.storage.onChanged.addListener((changes, area) => {
          try {
            if (typeof chrome === "undefined" || !chrome.runtime?.id) return;
            if (area === "local" && changes.lang) {
              extStoredSetting = changes.lang.newValue || "auto";
              extEffectiveLang = resolveEffectiveLanguage(extStoredSetting);
              applyExtI18n();
              notifyListeners();
            }
          } catch (_) {}
        });
      } catch (_) {}
      return;
    }
  } catch (_) {}

  extStoredSetting = "auto";
  extEffectiveLang = detectBrowserLanguage();
  applyExtI18n();
  if (cb) cb(extEffectiveLang, extStoredSetting);
}

function notifyListeners() {
  extListeners.forEach((fn) => {
    try {
      fn(extEffectiveLang, extStoredSetting);
    } catch (_) {}
  });
}

function onLanguageChange(fn) {
  if (typeof fn === "function") {
    extListeners.push(fn);
  }
}

window.ExtI18n = {
  t: extT,
  apply: applyExtI18n,
  init: initExtI18n,
  detectBrowserLanguage,
  getLang: () => extEffectiveLang,
  getSetting: () => extStoredSetting,
  onLanguageChange,
  setLang: (lang, cb) => {
    extStoredSetting = lang;
    extEffectiveLang = resolveEffectiveLanguage(lang);
    try {
      if (typeof chrome !== "undefined" && chrome.runtime?.id && chrome.storage?.local) {
        chrome.storage.local.set({ lang }, () => {
          try {
            applyExtI18n();
            notifyListeners();
            if (cb) cb(extEffectiveLang);
          } catch (_) {}
        });
        return;
      }
    } catch (_) {}
    applyExtI18n();
    notifyListeners();
    if (cb) cb(extEffectiveLang);
  }
};
