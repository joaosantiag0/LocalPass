# Extensão Chrome — LocalPass

## Instalar

1. Rode o LocalPass no PC (`./dist/localpass`).
2. Chrome → `chrome://extensions` → **Modo do desenvolvedor** → **Carregar sem compactação** → pasta `extension/`.
3. Recarregue a extensão após atualizar o LocalPass.

## Uso

1. Clique no ícone da extensão.
2. Digite a **senha mestra** e **Desbloquear**.
3. **Este site** — contas que batem com a URL da aba (preencher / copiar 2FA).
4. **Cofre** — lista completa; clique em um **Site** para ver contas, em **2FA** para copiar código, em **Nota** para copiar texto.

O cofre precisa já existir (criado uma vez no app em http://127.0.0.1:17890).

Requisitos: LocalPass em execução na mesma máquina. Ao **bloquear** (🔒 no popup), a sessão da extensão encerra.
