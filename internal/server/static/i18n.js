/**
 * LocalPass — Internationalization (i18n) Module
 * Supported Languages:
 *   - en: English (Default)
 *   - pt: Português
 *   - es: Español
 */

const TRANSLATIONS = {
  en: {
    // App & Head
    "app.title": "LocalPass — Secure Password Manager",

    // Auth Screen
    "auth.subtitle_unlock": "Enter your master password to unlock your secure vault.",
    "auth.subtitle_create": "First use: set a master password to create your secure vault.",
    "auth.master_password": "Master Password",
    "auth.confirm_master_password": "Confirm Master Password",
    "auth.toggle_password_title": "Show/Hide password",
    "auth.caps_warning": "⚠️ Caps Lock is on",
    "auth.strength_label": "Password strength",
    "auth.unlock_button": "Unlock Vault",
    "auth.create_button": "Create Secure Vault",
    "auth.processing": "Processing…",
    "auth.encryption_badge": "Argon2id + XChaCha20-Poly1305 Encryption",
    "auth.copy_path_title": "Click to copy path",
    "auth.local_path_fallback": "Local",
    "auth.passwords_dont_match": "Master passwords do not match.",
    "auth.unlocked_success": "Vault unlocked successfully",

    // Header
    "header.status_tooltip": "Local vault unlocked and active",
    "header.status_text": "Vault Active",
    "header.search_placeholder": "Search by title, username or site… (Cmd+K)",
    "header.clear_search": "Clear search",
    "header.generator_btn": "Generator",
    "header.generator_title": "Secure Password Generator",
    "header.tools_btn": "Tools",
    "header.lock_btn": "Lock",
    "header.lock_title": "Lock Vault (Esc)",
    "header.language": "Language",

    // Tools Dropdown
    "tools.import_bitwarden": "Import Bitwarden (JSON)",
    "tools.merge_domain": "Merge by Domain",
    "tools.dedup_sites": "Remove duplicate logins",
    "tools.extension_connect": "Connect Chrome extension",
    "tools.extension_revoke": "Revoke extension pairing",
    "tools.extension_devices": "Manage paired browsers",
    "devices.title": "Paired browsers",
    "devices.desc": "Each browser has its own credential. Revoking one does not unpair the others.",
    "devices.empty": "No paired browsers yet.",
    "devices.close": "Close",
    "devices.revoke": "Revoke",
    "devices.revoke_desc": "Revoke the credential for {0}? It will need a new pairing code.",
    "devices.revoked": "Browser unpaired.",
    "devices.created": "Paired",
    "devices.last_used": "Last use",
    "devices.expires": "Expires",
    "devices.expired": "expired",
    "devices.never": "never",
    "tools.autostart_enable": "Start on system boot",
    "tools.autostart_disable": "Disable start on system boot",

    // Sidebar
    "sidebar.new_item": "New Item",
    "sidebar.new_site_title": "Site / Login",
    "sidebar.new_site_desc": "Domain with one or more accounts",
    "sidebar.new_password_title": "Password",
    "sidebar.new_password_desc": "Single login with username and password",
    "sidebar.new_note_title": "Secure Note",
    "sidebar.new_note_desc": "Texts, keys and confidential data",
    "sidebar.new_totp_title": "2FA Code",
    "sidebar.new_totp_desc": "Two-factor authentication (TOTP)",
    "sidebar.empty": "No items found",
    "sidebar.db_path_title": "Local database path",

    // Category Nav
    "nav.all": "All",
    "nav.sites": "Sites",
    "nav.passwords": "Passwords",
    "nav.notes": "Notes",
    "nav.totp": "2FA",

    // Detail View
    "detail.empty_title": "No item selected",
    "detail.empty_desc": "Select an item from the list or create a new one to view details and protected passwords.",
    "detail.create_first": "+ Create first item",
    "detail.updated_at": "Updated at {0}",
    "detail.edit": "Edit",
    "detail.delete": "Delete",
    "detail.associated_accounts": "Associated Accounts ({0})",
    "detail.account_num": "Account {0}",
    "detail.auth_code_2fa": "AUTHENTICATION CODE (2FA)",
    "detail.copy_code": "Copy Code",
    "detail.content": "Content",
    "detail.load_error": "Error loading item: ",

    // Common Field Labels & Actions
    "field.url": "URL",
    "field.domain": "Domain",
    "field.username": "Username",
    "field.password": "Password",
    "field.notes": "Notes",
    "field.open_link": "Open link",
    "field.copy_url": "Copy URL",
    "field.copy_username": "Copy Username",
    "field.copy_password": "Copy Password",
    "field.copy_notes": "Copy Notes",
    "field.copy_note": "Copy Note",
    "field.copy": "Copy",
    "field.show_hide": "Show/Hide",

    // Edit Form
    "edit.new_item": "New {0}",
    "edit.edit_item": "Edit {0}",
    "edit.item_title": "Item Title",
    "edit.item_title_placeholder": "E.g.: Google, Netflix, Bank...",
    "edit.url_label": "Service / Website URL",
    "edit.username_label": "Username or Email",
    "edit.notes_label": "Additional Notes",
    "edit.notes_placeholder": "Security questions, notes, etc.",
    "edit.domain_label": "Primary Domain",
    "edit.site_accounts": "Site Accounts",
    "edit.add_account": "+ Add Account",
    "edit.note_body_label": "Secure Note Content",
    "edit.note_body_placeholder": "Enter your confidential text here…",
    "edit.totp_secret_label": "2FA Secret Key (Base32)",
    "edit.totp_secret_hint": "Usually provided when configuring two-factor authentication on a website.",
    "edit.cancel": "Cancel",
    "edit.save": "Save Changes",
    "edit.acc_label": "Label / Identification",
    "edit.acc_label_placeholder": "Personal, Work, etc.",
    "edit.acc_totp": "2FA Secret (Base32 - Optional)",
    "edit.acc_notes": "Account Notes",
    "edit.acc_notes_placeholder": "Specific details for this account",
    "edit.remove_acc_title": "Remove this account",
    "edit.generate_password_title": "Generate Secure Password",
    "edit.title_required": "Please provide a title for the item",
    "edit.created_success": "Item created successfully",
    "edit.saved_success": "Changes saved",
    "edit.save_error": "Error saving: ",
    "edit.conflict": "This item changed in another window. Reloaded it; review before saving again.",
    "edit.conflict_title": "Item changed elsewhere",
    "edit.conflict_keep": "Your draft is still in the form. Reload the latest version and discard it?",
    "edit.reload": "Reload",
    "edit.conflict_kept": "Draft kept. Review the changes and save again.",
    "edit.domain_change_title": "Change domain?",
    "edit.domain_change_desc": "This item will be repointed from {0} to {1}. Autofill will only use it on the new host afterwards.",
    "edit.domain_change_confirm": "Change domain",

    // Delete Modal
    "delete.title": "Delete Item",
    "delete.message": 'Are you sure you want to delete "{0}"? This action cannot be undone.',
    "delete.success": "Item deleted",
    "delete.error": "Error deleting: ",

    // Generator Modal
    "generator.title": "Secure Password Generator",
    "generator.generating": "Generating…",
    "generator.refresh_title": "Generate another password",
    "generator.copy_btn": "Copy",
    "generator.length": "Length: {0} characters",
    "generator.uppercase": "Uppercase (A-Z)",
    "generator.lowercase": "Lowercase (a-z)",
    "generator.numbers": "Numbers (0-9)",
    "generator.symbols": "Symbols (!@#$%)",
    "generator.close": "Close",
    "generator.apply": "Insert into field",
    "generator.copied": "Generated password",
    "generator.applied": "Password applied to field!",

    // Confirm Modal
    "confirm.default_title": "Confirmation",
    "confirm.cancel": "Cancel",
    "confirm.confirm": "Confirm",
    "confirm.discard_title": "Discard changes?",
    "confirm.discard_message": "There are unsaved changes. Do you want to exit edit mode?",

    // Step-up
    "stepup.title": "Confirm your master password",
    "stepup.desc": "Editing or deleting items requires reauthentication. The step-up session lasts 5 minutes.",
    "stepup.placeholder": "Master password",
    "stepup.confirm": "Confirm",
    "stepup.required": "Enter your master password.",
    "stepup.failed": "Reauthentication failed.",

    // Password Strength
    "strength.empty": "Empty",
    "strength.weak": "Weak",
    "strength.fair": "Fair",
    "strength.good": "Good",
    "strength.strong": "Very Strong",
    "strength.prefix": "Strength: {0}",

    // Item Types
    "type.site": "Site",
    "type.password": "Password",
    "type.note": "Note",
    "type.totp": "2FA",
    "type.site_with_totp": "Site with 2FA",
    "type.site_with_accounts": "Site with accounts",

    // Toasts & Clipboard
    "toast.nothing_to_copy": "Nothing to copy",
    "toast.copied": "{0} copied!",
    "toast.copy_failed": "Failed to copy",
    "toast.vault_locked": "Vault locked",
    "toast.vault_lock_unconfirmed": "Could not confirm the lock on the server.",
    "toast.vault_path": "Vault path",
    "toast.totp_code": "2FA Code",

    // Extension Connect
    "ext.token_label": "Extension token",
    "ext.modal_title": "Chrome Extension",
    "ext.pair_desc": "Pairing code: {0}\n\nIn Chrome: open LocalPass → Pair extension → enter this code. It expires in 2 minutes and can be used once. The extension never receives your master token; editing stays in the dashboard.",
    "ext.revoke_title": "Revoke extension pairing",
    "ext.revoke_desc": "This removes the scoped extension credential from the server. The extension will need a new pairing code.",
    "ext.revoke_confirm": "Revoke",
    "ext.revoke_success": "Extension pairing revoked.",

    // Autostart
    "autostart.confirm_enable_title": "Start on system boot",
    "autostart.confirm_disable_title": "Disable auto-start",
    "autostart.confirm_enable_desc": "LocalPass will be copied to a permanent folder and start on PC boot (without opening browser). Access http://127.0.0.1:17890 when needed.",
    "autostart.confirm_disable_desc": "LocalPass will no longer start automatically when turning on the computer.",
    "autostart.btn_enable": "Enable",
    "autostart.btn_disable": "Disable",
    "autostart.success_enabled": "Boot startup enabled. Restart your PC to test.",
    "autostart.success_disabled": "Boot startup disabled.",

    // Bitwarden & Dedup
    "import.confirm_title": "Import from Bitwarden",
    "import.confirm_desc": 'Do you want to import vault from "{0}"? Items from the same domain will be automatically consolidated into a Site with multiple accounts.',
    "import.btn": "Import",
    "import.duplicates_removed": " {0} duplicates removed.",
    "import.success": "Import completed: {0} sites, {1} accounts, and {2} notes.{3}",
    "import.error": "Import error: ",
    "import.partial": "{0} item(s) were rejected (invalid domain/URL or 2FA) and were not imported.",
    "merge.confirm_title": "Merge Items by Domain",
    "merge.confirm_desc": "This action will consolidate all individual Password and 2FA items that share the same URL into 'Site' items. Do you want to continue?",
    "merge.btn": "Consolidate",
    "merge.success": "Merge completed: {0} sites and {1} accounts created.",
    "merge.error": "Error merging: ",
    "dedup.confirm_title": "Remove duplicate logins",
    "dedup.confirm_desc": "In each site, accounts with the same username and password will be merged. Accounts with different passwords are kept.",
    "dedup.btn": "Remove",
    "dedup.success": "Done: {0} duplicate logins removed across {1} sites.",
    "dedup.error": "Error removing duplicates: ",

    // Draft Titles
    "draft.new_site": "New Site",
    "draft.new_password": "New Password",
    "draft.new_note": "New Note",
    "draft.new_totp": "New 2FA",
    "draft.default_account_label": "Primary"
  },

  pt: {
    // App & Head
    "app.title": "LocalPass — Gerenciador Seguro de Senhas",

    // Auth Screen
    "auth.subtitle_unlock": "Digite a senha mestra para desbloquear seu cofre seguro.",
    "auth.subtitle_create": "Primeiro uso: defina a senha mestra para criar seu cofre seguro.",
    "auth.master_password": "Senha Mestra",
    "auth.confirm_master_password": "Confirmar Senha Mestra",
    "auth.toggle_password_title": "Mostrar/Ocultar senha",
    "auth.caps_warning": "⚠️ Caps Lock está ativado",
    "auth.strength_label": "Força da senha",
    "auth.unlock_button": "Desbloquear Cofre",
    "auth.create_button": "Criar Cofre Seguro",
    "auth.processing": "Processando…",
    "auth.encryption_badge": "Criptografia Argon2id + XChaCha20-Poly1305",
    "auth.copy_path_title": "Clique para copiar o caminho",
    "auth.local_path_fallback": "Local",
    "auth.passwords_dont_match": "As senhas mestras não coincidem.",
    "auth.unlocked_success": "Cofre desbloqueado com sucesso",

    // Header
    "header.status_tooltip": "Cofre local desbloqueado e ativo",
    "header.status_text": "Cofre Ativo",
    "header.search_placeholder": "Buscar por título, usuário ou site… (Cmd+K)",
    "header.clear_search": "Limpar busca",
    "header.generator_btn": "Gerador",
    "header.generator_title": "Gerador de Senhas Seguras",
    "header.tools_btn": "Ferramentas",
    "header.lock_btn": "Bloquear",
    "header.lock_title": "Bloquear Cofre (Esc)",
    "header.language": "Idioma",

    // Tools Dropdown
    "tools.import_bitwarden": "Importar Bitwarden (JSON)",
    "tools.merge_domain": "Unir por Domínio",
    "tools.dedup_sites": "Remover logins duplicados",
    "tools.extension_connect": "Conectar extensão Chrome",
    "tools.extension_revoke": "Revogar pareamento da extensão",
    "tools.extension_devices": "Gerenciar navegadores pareados",
    "devices.title": "Navegadores pareados",
    "devices.desc": "Cada navegador tem a própria credencial. Revogar um não desfaz o pareamento dos outros.",
    "devices.empty": "Nenhum navegador pareado ainda.",
    "devices.close": "Fechar",
    "devices.revoke": "Revogar",
    "devices.revoke_desc": "Revogar a credencial de {0}? Será necessário um novo código de pareamento.",
    "devices.revoked": "Navegador desconectado.",
    "devices.created": "Pareado em",
    "devices.last_used": "Último uso",
    "devices.expires": "Expira em",
    "devices.expired": "expirado",
    "devices.never": "nunca",
    "tools.autostart_enable": "Iniciar com o sistema",
    "tools.autostart_disable": "Desativar início com o sistema",

    // Sidebar
    "sidebar.new_item": "Novo Item",
    "sidebar.new_site_title": "Site / Login",
    "sidebar.new_site_desc": "Domínio com uma ou mais contas",
    "sidebar.new_password_title": "Senha Avulsa",
    "sidebar.new_password_desc": "Login simples com usuário e senha",
    "sidebar.new_note_title": "Nota Segura",
    "sidebar.new_note_desc": "Textos, chaves e dados sigilosos",
    "sidebar.new_totp_title": "Código 2FA",
    "sidebar.new_totp_desc": "Autenticação em duas etapas (TOTP)",
    "sidebar.empty": "Nenhum item encontrado",
    "sidebar.db_path_title": "Caminho do banco local",

    // Category Nav
    "nav.all": "Todos",
    "nav.sites": "Sites",
    "nav.passwords": "Senhas",
    "nav.notes": "Notas",
    "nav.totp": "2FA",

    // Detail View
    "detail.empty_title": "Nenhum item selecionado",
    "detail.empty_desc": "Selecione um item da lista ou crie um novo para visualizar detalhes e senhas protegidas.",
    "detail.create_first": "+ Criar primeiro item",
    "detail.updated_at": "Atualizado em {0}",
    "detail.edit": "Editar",
    "detail.delete": "Excluir",
    "detail.associated_accounts": "Contas Associadas ({0})",
    "detail.account_num": "Conta {0}",
    "detail.auth_code_2fa": "CÓDIGO DE AUTENTICAÇÃO (2FA)",
    "detail.copy_code": "Copiar Código",
    "detail.content": "Conteúdo",
    "detail.load_error": "Erro ao carregar item: ",

    // Common Field Labels & Actions
    "field.url": "URL",
    "field.domain": "Domínio",
    "field.username": "Usuário",
    "field.password": "Senha",
    "field.notes": "Notas",
    "field.open_link": "Abrir link",
    "field.copy_url": "Copiar URL",
    "field.copy_username": "Copiar Usuário",
    "field.copy_password": "Copiar Senha",
    "field.copy_notes": "Copiar Notas",
    "field.copy_note": "Copiar Nota",
    "field.copy": "Copiar",
    "field.show_hide": "Mostrar/Ocultar",

    // Edit Form
    "edit.new_item": "Novo(a) {0}",
    "edit.edit_item": "Editar {0}",
    "edit.item_title": "Título do Item",
    "edit.item_title_placeholder": "Ex.: Google, Netflix, Banco...",
    "edit.url_label": "URL do Serviço / Website",
    "edit.username_label": "Usuário ou E-mail",
    "edit.notes_label": "Notas Adicionais",
    "edit.notes_placeholder": "Perguntas de segurança, observações, etc.",
    "edit.domain_label": "Domínio Principal",
    "edit.site_accounts": "Contas do Site",
    "edit.add_account": "+ Adicionar Conta",
    "edit.note_body_label": "Conteúdo da Nota Segura",
    "edit.note_body_placeholder": "Digite seu texto confidencial aqui…",
    "edit.totp_secret_label": "Chave Secreta do 2FA (Base32)",
    "edit.totp_secret_hint": "Geralmente fornecida ao configurar a autenticação de 2 fatores em um site.",
    "edit.cancel": "Cancelar",
    "edit.save": "Salvar Alterações",
    "edit.acc_label": "Identificação / Rótulo",
    "edit.acc_label_placeholder": "Pessoal, Trabalho, etc.",
    "edit.acc_totp": "Segredo 2FA (Base32 - Opcional)",
    "edit.acc_notes": "Notas da Conta",
    "edit.acc_notes_placeholder": "Detalhes específicos desta conta",
    "edit.remove_acc_title": "Remover esta conta",
    "edit.generate_password_title": "Gerar Senha Segura",
    "edit.title_required": "Por favor, informe o título do item",
    "edit.created_success": "Item criado com sucesso",
    "edit.saved_success": "Alterações salvas",
    "edit.save_error": "Erro ao salvar: ",
    "edit.conflict": "Este item foi alterado em outra janela. Recarregamos; revise antes de salvar de novo.",
    "edit.conflict_title": "Item alterado em outra janela",
    "edit.conflict_keep": "Seu rascunho continua no formulário. Recarregar a versão mais recente e descartá-lo?",
    "edit.reload": "Recarregar",
    "edit.conflict_kept": "Rascunho mantido. Revise as alterações e salve de novo.",
    "edit.domain_change_title": "Mudar o domínio?",
    "edit.domain_change_desc": "Este item será reapontado de {0} para {1}. O preenchimento automático só o usará no novo host depois disso.",
    "edit.domain_change_confirm": "Mudar domínio",

    // Delete Modal
    "delete.title": "Excluir Item",
    "delete.message": 'Tem certeza que deseja excluir "{0}"? Esta ação não pode ser desfeita.',
    "delete.success": "Item excluído",
    "delete.error": "Erro ao excluir: ",

    // Generator Modal
    "generator.title": "Gerador de Senha Segura",
    "generator.generating": "Gerando…",
    "generator.refresh_title": "Gerar outra senha",
    "generator.copy_btn": "Copiar",
    "generator.length": "Comprimento: {0} caracteres",
    "generator.uppercase": "Maiúsculas (A-Z)",
    "generator.lowercase": "Minúsculas (a-z)",
    "generator.numbers": "Números (0-9)",
    "generator.symbols": "Símbolos (!@#$%)",
    "generator.close": "Fechar",
    "generator.apply": "Inserir no campo",
    "generator.copied": "Senha gerada",
    "generator.applied": "Senha aplicada ao campo!",

    // Confirm Modal
    "confirm.default_title": "Confirmação",
    "confirm.cancel": "Cancelar",
    "confirm.confirm": "Confirmar",
    "confirm.discard_title": "Descartar alterações?",
    "confirm.discard_message": "Existem alterações não salvas. Deseja sair do modo de edição?",

    // Step-up
    "stepup.title": "Confirme sua senha mestra",
    "stepup.desc": "Editar ou excluir itens exige reautenticação. A sessão de step-up dura 5 minutos.",
    "stepup.placeholder": "Senha mestra",
    "stepup.confirm": "Confirmar",
    "stepup.required": "Digite sua senha mestra.",
    "stepup.failed": "Falha na reautenticação.",

    // Password Strength
    "strength.empty": "Vazia",
    "strength.weak": "Fraca",
    "strength.fair": "Razoável",
    "strength.good": "Boa",
    "strength.strong": "Muito Forte",
    "strength.prefix": "Força: {0}",

    // Item Types
    "type.site": "Site",
    "type.password": "Senha",
    "type.note": "Nota",
    "type.totp": "2FA",
    "type.site_with_totp": "Site com 2FA",
    "type.site_with_accounts": "Site com contas",

    // Toasts & Clipboard
    "toast.nothing_to_copy": "Nada para copiar",
    "toast.copied": "{0} copiado!",
    "toast.copy_failed": "Falha ao copiar",
    "toast.vault_locked": "Cofre bloqueado",
    "toast.vault_lock_unconfirmed": "Não foi possível confirmar o bloqueio no servidor.",
    "toast.vault_path": "Caminho do cofre",
    "toast.totp_code": "Código 2FA",

    // Extension Connect
    "ext.token_label": "Token da extensão",
    "ext.modal_title": "Extensão Chrome",
    "ext.pair_desc": "Código de pareamento: {0}\n\nNo Chrome: abra o LocalPass → Parear extensão → digite este código. Ele expira em 2 minutos e só pode ser usado uma vez. A extensão nunca recebe o token principal; edição fica no dashboard.",
    "ext.revoke_title": "Revogar pareamento da extensão",
    "ext.revoke_desc": "Isso remove a credencial escopada da extensão no servidor. Será necessário um novo código de pareamento.",
    "ext.revoke_confirm": "Revogar",
    "ext.revoke_success": "Pareamento da extensão revogado.",

    // Autostart
    "autostart.confirm_enable_title": "Iniciar com o sistema",
    "autostart.confirm_disable_title": "Desativar início automático",
    "autostart.confirm_enable_desc": "O LocalPass será copiado para uma pasta fixa e iniciará ao ligar o PC (sem abrir o navegador). Acesse http://127.0.0.1:17890 quando precisar.",
    "autostart.confirm_disable_desc": "O LocalPass não iniciará mais automaticamente ao ligar o computador.",
    "autostart.btn_enable": "Ativar",
    "autostart.btn_disable": "Desativar",
    "autostart.success_enabled": "Início no boot ativado. Reinicie o PC para testar.",
    "autostart.success_disabled": "Início no boot desativado.",

    // Bitwarden & Dedup
    "import.confirm_title": "Importar do Bitwarden",
    "import.confirm_desc": 'Deseja importar o cofre a partir de "{0}"? Itens do mesmo domínio serão automaticamente consolidados em um Site com múltiplas contas.',
    "import.btn": "Importar",
    "import.duplicates_removed": " {0} duplicados removidos.",
    "import.success": "Importação concluída: {0} sites, {1} contas e {2} notas.{3}",
    "import.error": "Erro na importação: ",
    "import.partial": "{0} item(ns) foram rejeitados (domínio/URL ou 2FA inválidos) e não foram importados.",
    "merge.confirm_title": "Unir Itens por Domínio",
    "merge.confirm_desc": "Esta ação consolidará todos os itens soltos de Senha e 2FA que possuem a mesma URL em itens do tipo 'Site'. Deseja continuar?",
    "merge.btn": "Consolidar",
    "merge.success": "União concluída: {0} sites e {1} contas criadas.",
    "merge.error": "Erro ao unir: ",
    "dedup.confirm_title": "Remover logins duplicados",
    "dedup.confirm_desc": "Em cada site, contas com o mesmo usuário e a mesma senha serão unidas. Contas com senha diferente são mantidas.",
    "dedup.btn": "Remover",
    "dedup.success": "Pronto: {0} logins duplicados removidos em {1} sites.",
    "dedup.error": "Erro ao remover duplicados: ",

    // Draft Titles
    "draft.new_site": "Novo Site",
    "draft.new_password": "Nova Senha",
    "draft.new_note": "Nova Nota",
    "draft.new_totp": "Novo 2FA",
    "draft.default_account_label": "Principal"
  },

  es: {
    // App & Head
    "app.title": "LocalPass — Gestor Seguro de Contraseñas",

    // Auth Screen
    "auth.subtitle_unlock": "Ingrese la contraseña maestra para desbloquear su bóveda segura.",
    "auth.subtitle_create": "Primer uso: establezca una contraseña maestra para crear su bóveda segura.",
    "auth.master_password": "Contraseña Maestra",
    "auth.confirm_master_password": "Confirmar Contraseña Maestra",
    "auth.toggle_password_title": "Mostrar/Ocultar contraseña",
    "auth.caps_warning": "⚠️ Bloq Mayús está activado",
    "auth.strength_label": "Seguridad de la contraseña",
    "auth.unlock_button": "Desbloquear Bóveda",
    "auth.create_button": "Crear Bóveda Segura",
    "auth.processing": "Procesando…",
    "auth.encryption_badge": "Cifrado Argon2id + XChaCha20-Poly1305",
    "auth.copy_path_title": "Clic para copiar la ruta",
    "auth.local_path_fallback": "Local",
    "auth.passwords_dont_match": "Las contraseñas maestras no coinciden.",
    "auth.unlocked_success": "Bóveda desbloqueada con éxito",

    // Header
    "header.status_tooltip": "Bóveda local desbloqueada y activa",
    "header.status_text": "Bóveda Activa",
    "header.search_placeholder": "Buscar por título, usuario o sitio… (Cmd+K)",
    "header.clear_search": "Limpiar búsqueda",
    "header.generator_btn": "Generador",
    "header.generator_title": "Generador de Contraseñas Seguras",
    "header.tools_btn": "Herramientas",
    "header.lock_btn": "Bloquear",
    "header.lock_title": "Bloquear Bóveda (Esc)",
    "header.language": "Idioma",

    // Tools Dropdown
    "tools.import_bitwarden": "Importar Bitwarden (JSON)",
    "tools.merge_domain": "Unir por Dominio",
    "tools.dedup_sites": "Eliminar inicios de sesión duplicados",
    "tools.extension_connect": "Conectar extensión de Chrome",
    "tools.extension_revoke": "Revocar emparejamiento de la extensión",
    "tools.extension_devices": "Gestionar navegadores emparejados",
    "devices.title": "Navegadores emparejados",
    "devices.desc": "Cada navegador tiene su propia credencial. Revocar uno no desempareja a los demás.",
    "devices.empty": "Aún no hay navegadores emparejados.",
    "devices.close": "Cerrar",
    "devices.revoke": "Revocar",
    "devices.revoke_desc": "¿Revocar la credencial de {0}? Necesitará un nuevo código de emparejamiento.",
    "devices.revoked": "Navegador desemparejado.",
    "devices.created": "Emparejado",
    "devices.last_used": "Último uso",
    "devices.expires": "Expira el",
    "devices.expired": "expirado",
    "devices.never": "nunca",
    "tools.autostart_enable": "Iniciar con el sistema",
    "tools.autostart_disable": "Desactivar inicio con el sistema",

    // Sidebar
    "sidebar.new_item": "Nuevo Elemento",
    "sidebar.new_site_title": "Sitio / Inicio de sesión",
    "sidebar.new_site_desc": "Dominio con una o más cuentas",
    "sidebar.new_password_title": "Contraseña",
    "sidebar.new_password_desc": "Inicio de sesión simple con usuario y contraseña",
    "sidebar.new_note_title": "Nota Segura",
    "sidebar.new_note_desc": "Textos, claves y datos confidenciales",
    "sidebar.new_totp_title": "Código 2FA",
    "sidebar.new_totp_desc": "Autenticación de dos factores (TOTP)",
    "sidebar.empty": "No se encontraron elementos",
    "sidebar.db_path_title": "Ruta de la base de datos local",

    // Category Nav
    "nav.all": "Todos",
    "nav.sites": "Sitios",
    "nav.passwords": "Contraseñas",
    "nav.notes": "Notas",
    "nav.totp": "2FA",

    // Detail View
    "detail.empty_title": "Ningún elemento seleccionado",
    "detail.empty_desc": "Seleccione un elemento de la lista o cree uno nuevo para ver detalles y contraseñas protegidas.",
    "detail.create_first": "+ Crear primer elemento",
    "detail.updated_at": "Actualizado el {0}",
    "detail.edit": "Editar",
    "detail.delete": "Eliminar",
    "detail.associated_accounts": "Cuentas Asociadas ({0})",
    "detail.account_num": "Cuenta {0}",
    "detail.auth_code_2fa": "CÓDIGO DE AUTENTICACIÓN (2FA)",
    "detail.copy_code": "Copiar Código",
    "detail.content": "Contenido",
    "detail.load_error": "Error al cargar elemento: ",

    // Common Field Labels & Actions
    "field.url": "URL",
    "field.domain": "Dominio",
    "field.username": "Usuario",
    "field.password": "Contraseña",
    "field.notes": "Notas",
    "field.open_link": "Abrir enlace",
    "field.copy_url": "Copiar URL",
    "field.copy_username": "Copiar usuario",
    "field.copy_password": "Copiar contraseña",
    "field.copy_notes": "Copiar notas",
    "field.copy_note": "Copiar nota",
    "field.copy": "Copiar",
    "field.show_hide": "Mostrar/Ocultar",

    // Edit Form
    "edit.new_item": "Nuevo(a) {0}",
    "edit.edit_item": "Editar {0}",
    "edit.item_title": "Título del Elemento",
    "edit.item_title_placeholder": "Ej.: Google, Netflix, Banco...",
    "edit.url_label": "URL del servicio / sitio web",
    "edit.username_label": "Usuario o correo electrónico",
    "edit.notes_label": "Notas adicionales",
    "edit.notes_placeholder": "Preguntas de seguridad, notas, etc.",
    "edit.domain_label": "Dominio principal",
    "edit.site_accounts": "Cuentas del Sitio",
    "edit.add_account": "+ Agregar cuenta",
    "edit.note_body_label": "Contenido de la nota segura",
    "edit.note_body_placeholder": "Escriba su texto confidencial aquí…",
    "edit.totp_secret_label": "Clave secreta 2FA (Base32)",
    "edit.totp_secret_hint": "Generalmente provista al configurar la autenticación de dos factores en un sitio.",
    "edit.cancel": "Cancelar",
    "edit.save": "Guardar cambios",
    "edit.acc_label": "Identificación / Etiqueta",
    "edit.acc_label_placeholder": "Personal, Trabajo, etc.",
    "edit.acc_totp": "Secreto 2FA (Base32 - Opcional)",
    "edit.acc_notes": "Notas de la cuenta",
    "edit.acc_notes_placeholder": "Detalles específicos de esta cuenta",
    "edit.remove_acc_title": "Eliminar esta cuenta",
    "edit.generate_password_title": "Generar contraseña segura",
    "edit.title_required": "Por favor, ingrese el título del elemento",
    "edit.created_success": "Elemento creado con éxito",
    "edit.saved_success": "Cambios guardados",
    "edit.save_error": "Error al guardar: ",
    "edit.conflict": "Este elemento cambió en otra ventana. Lo recargamos; revísalo antes de guardar de nuevo.",
    "edit.conflict_title": "Elemento cambiado en otra ventana",
    "edit.conflict_keep": "Tu borrador sigue en el formulario. ¿Recargar la versión más reciente y descartarlo?",
    "edit.reload": "Recargar",
    "edit.conflict_kept": "Borrador conservado. Revisa los cambios y guarda de nuevo.",
    "edit.domain_change_title": "¿Cambiar el dominio?",
    "edit.domain_change_desc": "Este elemento se reasignará de {0} a {1}. El autocompletado solo lo usará en el nuevo host a partir de ahora.",
    "edit.domain_change_confirm": "Cambiar dominio",

    // Delete Modal
    "delete.title": "Eliminar Elemento",
    "delete.message": '¿Está seguro de que desea eliminar "{0}"? Esta acción no se puede deshacer.',
    "delete.success": "Elemento eliminado",
    "delete.error": "Error al eliminar: ",

    // Generator Modal
    "generator.title": "Generador de Contraseñas Seguras",
    "generator.generating": "Generando…",
    "generator.refresh_title": "Generar otra contraseña",
    "generator.copy_btn": "Copiar",
    "generator.length": "Longitud: {0} caracteres",
    "generator.uppercase": "Mayúsculas (A-Z)",
    "generator.lowercase": "Minúsculas (a-z)",
    "generator.numbers": "Números (0-9)",
    "generator.symbols": "Símbolos (!@#$%)",
    "generator.close": "Cerrar",
    "generator.apply": "Insertar en el campo",
    "generator.copied": "Contraseña generada",
    "generator.applied": "¡Contraseña aplicada al campo!",

    // Confirm Modal
    "confirm.default_title": "Confirmación",
    "confirm.cancel": "Cancelar",
    "confirm.confirm": "Confirmar",
    "confirm.discard_title": "¿Descartar cambios?",
    "confirm.discard_message": "Hay cambios no guardados. ¿Desea salir del modo de edición?",

    // Step-up
    "stepup.title": "Confirme su contraseña maestra",
    "stepup.desc": "Editar o eliminar elementos requiere reautenticación. La sesión de step-up dura 5 minutos.",
    "stepup.placeholder": "Contraseña maestra",
    "stepup.confirm": "Confirmar",
    "stepup.required": "Ingrese su contraseña maestra.",
    "stepup.failed": "Falló la reautenticación.",

    // Password Strength
    "strength.empty": "Vacía",
    "strength.weak": "Débil",
    "strength.fair": "Aceptable",
    "strength.good": "Buena",
    "strength.strong": "Muy Fuerte",
    "strength.prefix": "Seguridad: {0}",

    // Item Types
    "type.site": "Sitio",
    "type.password": "Contraseña",
    "type.note": "Nota",
    "type.totp": "2FA",
    "type.site_with_totp": "Sitio con 2FA",
    "type.site_with_accounts": "Sitio con cuentas",

    // Toasts & Clipboard
    "toast.nothing_to_copy": "Nada que copiar",
    "toast.copied": "¡{0} copiado!",
    "toast.copy_failed": "Error al copiar",
    "toast.vault_locked": "Bóveda bloqueada",
    "toast.vault_lock_unconfirmed": "No se pudo confirmar el bloqueo en el servidor.",
    "toast.vault_path": "Ruta de la bóveda",
    "toast.totp_code": "Código 2FA",

    // Extension Connect
    "ext.token_label": "Token de la extensión",
    "ext.modal_title": "Extensión de Chrome",
    "ext.pair_desc": "Código de emparejamiento: {0}\n\nEn Chrome: abra LocalPass → Emparejar extensión → ingrese este código. Expira en 2 minutos y solo se puede usar una vez. La extensión nunca recibe el token principal; la edición queda en el dashboard.",
    "ext.revoke_title": "Revocar emparejamiento de la extensión",
    "ext.revoke_desc": "Esto elimina la credencial con alcance de la extensión en el servidor. Se necesitará un nuevo código de emparejamiento.",
    "ext.revoke_confirm": "Revocar",
    "ext.revoke_success": "Emparejamiento de la extensión revocado.",

    // Autostart
    "autostart.confirm_enable_title": "Iniciar con el sistema",
    "autostart.confirm_disable_title": "Desactivar inicio automático",
    "autostart.confirm_enable_desc": "LocalPass se copiará a una carpeta fija y se iniciará al encender la PC (sin abrir el navegador). Acceda a http://127.0.0.1:17890 cuando lo necesite.",
    "autostart.confirm_disable_desc": "LocalPass ya no se iniciará automáticamente al encender la computadora.",
    "autostart.btn_enable": "Activar",
    "autostart.btn_disable": "Desactivar",
    "autostart.success_enabled": "Inicio en el arranque activado. Reinicie la PC para probar.",
    "autostart.success_disabled": "Inicio en el arranque desactivado.",

    // Bitwarden & Dedup
    "import.confirm_title": "Importar desde Bitwarden",
    "import.confirm_desc": '¿Desea importar la bóveda desde "{0}"? Los elementos del mismo dominio se consolidarán automáticamente en un Sitio con múltiples cuentas.',
    "import.btn": "Importar",
    "import.duplicates_removed": " {0} duplicados eliminados.",
    "import.success": "Importación completada: {0} sitios, {1} cuentas y {2} notas.{3}",
    "import.error": "Error en la importación: ",
    "import.partial": "{0} elemento(s) fueron rechazados (dominio/URL o 2FA inválidos) y no se importaron.",
    "merge.confirm_title": "Unir elementos por dominio",
    "merge.confirm_desc": "Esta acción consolidará todos los elementos individuales de Contraseña y 2FA que comparten la misma URL en elementos de tipo 'Sitio'. ¿Desea continuar?",
    "merge.btn": "Consolidar",
    "merge.success": "Unión completada: {0} sitios y {1} cuentas creadas.",
    "merge.error": "Error al unir: ",
    "dedup.confirm_title": "Eliminar inicios de sesión duplicados",
    "dedup.confirm_desc": "En cada sitio, las cuentas con el mismo usuario y contraseña se unirán. Se conservan las cuentas con contraseñas diferentes.",
    "dedup.btn": "Eliminar",
    "dedup.success": "Listo: {0} inicios de sesión duplicados eliminados en {1} sitios.",
    "dedup.error": "Error al eliminar duplicados: ",

    // Draft Titles
    "draft.new_site": "Nuevo Sitio",
    "draft.new_password": "Nueva Contraseña",
    "draft.new_note": "Nueva Nota",
    "draft.new_totp": "Nuevo 2FA",
    "draft.default_account_label": "Principal"
  }
};

const SUPPORTED_LANGUAGES = [
  { code: "en", label: "English", flag: "🇺🇸", locale: "en-US" },
  { code: "pt", label: "Português", flag: "🇧🇷", locale: "pt-BR" },
  { code: "es", label: "Español", flag: "🇪🇸", locale: "es-ES" }
];

const DEFAULT_LANGUAGE = "en";

let currentLang = DEFAULT_LANGUAGE;
const listeners = [];

function detectBrowserLanguage() {
  try {
    const list = (typeof navigator !== "undefined" && navigator.languages && navigator.languages.length)
      ? navigator.languages
      : [navigator?.language || ""];
    for (const l of list) {
      if (!l) continue;
      const lower = l.toLowerCase();
      if (lower.startsWith("pt")) return "pt";
      if (lower.startsWith("es")) return "es";
      if (lower.startsWith("en")) return "en";
    }
  } catch (_) {}
  return DEFAULT_LANGUAGE;
}

function getStoredLanguage() {
  try {
    const saved = localStorage.getItem("localpass_lang");
    if (saved && TRANSLATIONS[saved]) {
      return saved;
    }
  } catch (_) {}
  return detectBrowserLanguage();
}

function initLanguage() {
  currentLang = getStoredLanguage();
  applyLanguage(currentLang, false);
}

function getLanguage() {
  return currentLang;
}

function getLanguageMeta(code) {
  return SUPPORTED_LANGUAGES.find((l) => l.code === (code || currentLang)) || SUPPORTED_LANGUAGES[0];
}

function t(key, ...params) {
  const dict = TRANSLATIONS[currentLang] || TRANSLATIONS[DEFAULT_LANGUAGE];
  let text = dict[key];
  if (text === undefined) {
    text = TRANSLATIONS[DEFAULT_LANGUAGE][key];
  }
  if (text === undefined) {
    return key;
  }
  if (params && params.length > 0) {
    for (let i = 0; i < params.length; i++) {
      text = text.replace(new RegExp(`\\{${i}\\}`, "g"), params[i]);
    }
  }
  return text;
}

function formatDate(isoStr) {
  if (!isoStr) return "";
  try {
    const d = new Date(isoStr);
    const meta = getLanguageMeta();
    return d.toLocaleDateString(meta.locale, {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });
  } catch (_) {
    return isoStr;
  }
}

function applyI18nToDOM() {
  document.documentElement.lang = getLanguageMeta().locale;
  document.title = t("app.title");

  // Elements with data-i18n
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) {
      el.textContent = t(key);
    }
  });

  // Elements with data-i18n-html
  document.querySelectorAll("[data-i18n-html]").forEach((el) => {
    const key = el.getAttribute("data-i18n-html");
    if (key) {
      el.innerHTML = t(key);
    }
  });

  // Elements with data-i18n-placeholder
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (key) {
      el.placeholder = t(key);
    }
  });

  // Elements with data-i18n-title
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const key = el.getAttribute("data-i18n-title");
    if (key) {
      el.title = t(key);
    }
  });

  // Sync active language buttons/chips
  document.querySelectorAll("[data-lang-choice]").forEach((el) => {
    const lang = el.getAttribute("data-lang-choice");
    el.classList.toggle("active", lang === currentLang);
  });

  const langLabel = document.getElementById("current-lang-label");
  if (langLabel) {
    langLabel.textContent = currentLang.toUpperCase();
  }

  // Update pills on auth screen
  document.querySelectorAll(".auth-lang-pill").forEach((pill) => {
    const lang = pill.getAttribute("data-lang");
    pill.classList.toggle("active", lang === currentLang);
  });
}

function setLanguage(lang) {
  if (!TRANSLATIONS[lang]) return;
  currentLang = lang;
  try {
    localStorage.setItem("localpass_lang", lang);
  } catch (_) {}
  applyLanguage(lang, true);
}

function applyLanguage(lang, notify = true) {
  applyI18nToDOM();
  if (notify) {
    listeners.forEach((fn) => {
      try {
        fn(lang);
      } catch (e) {
        console.error("i18n listener error", e);
      }
    });
  }
}

function onLanguageChange(fn) {
  if (typeof fn === "function") {
    listeners.push(fn);
  }
}

// Attach to window
window.I18n = {
  t,
  getLanguage,
  setLanguage,
  getLanguageMeta,
  SUPPORTED_LANGUAGES,
  DEFAULT_LANGUAGE,
  detectBrowserLanguage,
  initLanguage,
  applyI18nToDOM,
  onLanguageChange,
  formatDate
};

// Initial run
initLanguage();
