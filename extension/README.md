# Extensão Chrome — LocalPass (0.2.x)

## O que a extensão faz

- Mostra **somente metadados** dos logins que casam com a aba atual (rótulo, usuário, tem 2FA).
- Preenche usuário, senha e código 2FA **apenas depois de um clique no popup da extensão**.
- Não lê o cofre inteiro, não acessa `/api/items`, não tem UI injetada no DOM da página e não grava nada em `sessionStorage`/`localStorage` da página.
- Edição e exclusão de itens ficam no **dashboard** (`http://127.0.0.1:17890`), com reautenticação (step-up).

## Instalar / atualizar

1. Rode o LocalPass no PC (`./dist/localpass` ou `make run`).
2. Chrome → `chrome://extensions` → **Modo do desenvolvedor** → **Carregar sem compactação** → pasta `extension/`.
3. Se você já tinha a 0.1.x, clique em **Recarregar** na extensão e **recarregue as abas abertas**. A versão antiga usava o token principal e `/api/items`; ela quebra de propósito e deve ser atualizada.

O `manifest.json` tem uma `key` pública que fixa o ID da extensão. O ID de produção é `nccolbadjhgnhcmedmgacoenplcijlmp`; o ID mostrado em `chrome://extensions` deve ser esse (mesmo carregando unpacked).

## Parear (primeira vez ou após revogar)

1. No dashboard, desbloqueie o cofre.
2. **Ferramentas → Conectar extensão Chrome**. Aparece um **código de 8 dígitos**, válido por 2 minutos e de uso único.
3. Clique no ícone do LocalPass → **Pair extension** → digite o código.
4. A extensão guarda somente uma credencial escopada (`extToken`) e o ID pareado. O token principal do dashboard **nunca** vai para a extensão.

Se o servidor for reiniciado, o pareamento persiste (hash do token + origem ficam no `vault.db`). Se o token expirar (7 dias) ou for revogado, apare a novamente.

### `LOCALPASS_EXTENSION_ID`

Se você quiser fixar o ID no servidor:

```bash
LOCALPASS_EXTENSION_ID=nccolbadjhgnhcmedmgacoenplcijlmp ./dist/localpass
```

Com a variável definida, **somente** essa origem `chrome-extension://<id>` é aceita nas rotas de extensão e no pareamento. Sem ela, o primeiro pareamento registra o ID apresentado e os seguintes precisam ser exatamente o mesmo.

## Usar

1. Abra uma página **HTTPS** com login.
2. Clique no ícone do LocalPass.
3. Se o cofre estiver bloqueado, digite a senha mestra no popup (o servidor desbloqueia e devolve apenas a credencial da extensão).
4. Escolha a conta e clique **Fill**. O popup fecha; a senha e o código 2FA preenchem os campos da aba.

Para editar, excluir ou ver notas, use **Editar no dashboard** (ou o dashboard diretamente).

## Segurança e limites do P0

- `match` é metadata-only: **nunca** devolve senha, segredo TOTP ou nota.
- `fill` cria um **grant de uso único** com TTL de 45 s, vinculado a origem + `tabId` + `frameId` + item + conta. O segredo só é devolvido no `redeem`, uma vez; replay retorna 409.
- Preenchimento é bloqueado em `http://` por padrão.
- A UI de preenchimento é o popup da extensão (fora do DOM da página); a página não consegue disparar fill.
- O content script só aceita mensagem do próprio background da extensão e confere `location.origin`.
- O pareamento exige `Origin` exato quando presente; `Origin` ausente só é aceito com a credencial escopada válida. Gerar o código de pareamento no dashboard exige step-up.
- O botão **Lock** do popup só mostra a tela bloqueada depois que o servidor confirma. Se o POST falhar, o popup mostra um erro e orienta bloquear pelo dashboard (o cofre continua aberto no servidor).
- O content script remove do `sessionStorage` da página a chave legada `__lp_pending_login__` que a versão 0.1.x gravava, e só procura campo 2FA por `autocomplete="one-time-code"` ou nome/id com `otp`/`totp`/`2fa` isolado.
- Ainda é HTTP em loopback no P0: port squatting e um processo local que leia o perfil do Chrome continuam no modelo de ameaça (endurecido, mas não resolvido). O P1 substitui por Native Messaging com challenge-response/E2E e UI em iframe.
- Preenchimento no frame principal: se o formulário estiver num iframe, o P0 não preenche (limitação registrada para o P1).
- 2FA autônomo (item `totp` sem site) não aparece no preenchimento da aba; use o dashboard.

## Solução de problemas

- **"Não pareado" / volta para Pair:** o token expirou ou foi revogado. Gere um novo código no dashboard e pareie.
- **"Cofre bloqueado":** desbloqueie no popup ou no dashboard. Auto-lock de 15 min não é renovado por badge/match.
- **"Recarregue a página":** a aba foi aberta antes de instalar/atualizar a extensão; recarregue e tente de novo.
- **Preenchimento negado em HTTP:** use HTTPS; o P0 não preenche em texto claro.
