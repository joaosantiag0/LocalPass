# Extensão Chrome — LocalPass (0.4.x, Native Messaging)

## O que a extensão faz

- Mostra **somente metadados** dos logins que casam com a aba atual (rótulo, usuário, tem 2FA).
- Preenche usuário, senha e código 2FA **apenas depois de um clique no popup da extensão**.
- Fala **exclusivamente** com o Native Messaging host `com.localpass.host`; não faz `fetch`, não acessa `/api/*`, não guarda token do cofre.
- Não tem UI injetada no DOM da página e não grava nada em `sessionStorage`/`localStorage` da página.
- Edição e exclusão de itens continuam no **dashboard** (`http://127.0.0.1:17890`), com reautenticação (step-up).

## ID fixo da extensão

O `manifest.json` tem uma `key` pública que fixa o ID:

```
eciaacfdmnhnhacfloaejhoclgpfnakc
```

O manifest do host usa `allowed_origins: ["chrome-extension://eciaacfdmnhnhacfloaejhoclgpfnakc/"]`.
A chave privada correspondente **não está no repositório**; neste ambiente ela ficou em
`~/.localpass/extension-key.pem` (0600). Guarde/backupe esse arquivo se precisar publicar
outra versão com o mesmo ID. Sem ele, o ID muda e o host precisa ser reinstalado.

Confira o ID em `chrome://extensions`; ele deve ser exatamente o acima mesmo carregando
a pasta `extension/` sem compactação.

## Instalar / atualizar (macOS + Chrome — primeiro corte)

1. Compile os dois binários:
   ```bash
   make build
   # gera dist/localpass e dist/localpass-nmh
   ```
2. Instale o manifest do host (idempotente):
   ```bash
   ./dist/localpass install-native-host
   # --dry-run mostra o manifest sem gravar
   ```
   Isso escreve
   `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.localpass.host.json`
   apontando para `dist/localpass-nmh` e permite apenas o ID acima.
3. Chrome → `chrome://extensions` → **Modo do desenvolvedor** → **Carregar sem compactação** → pasta `extension/`.
4. Se já tinha a 0.2.x, clique em **Recarregar** na extensão e **recarregue as abas abertas**.
   A 0.2.x usava HTTP e token escopado; o caminho HTTP agora responde **410** e o pareamento
   antigo não vale mais. **Re-pareie.**

Se mover/renomear os binários, rode `./dist/localpass install-native-host` de novo para
apontar o manifest ao novo caminho do NMH.

## Parear (primeira vez, após revogar, expirar ou trocar de máquina)

1. No dashboard, desbloqueie o cofre.
2. **Ferramentas → Conectar extensão Chrome**. Aparece um **código de 8 dígitos**,
   válido por 2 minutos e de uso único.
3. Clique no ícone do LocalPass → **Pair extension** → digite o código (ou use a
   página de opções; pair/unpair sempre passam pelo service worker).
4. A extensão gera um par de chaves **Ed25519** com WebCrypto (`crypto.subtle`,
   `extractable:false`) e envia **somente a chave pública** no `pair`. A chave
   privada fica como `CryptoKey` não-extraível no **IndexedDB** da extensão
   (store `localpass-device` → `keys` → `device-signing-key`); ela não é
   exportável como bytes nem vai para `chrome.storage.local`.
5. A partir daí cada sessão do host recebe um **nonce** (60 s, uma tentativa) e
   a extensão assina `localpass-nmh-v2\n<nonce>`; o daemon verifica com a chave
   pública. O servidor guarda **só a chave pública** — não existe segredo
   simétrico de dispositivo no `vault.db`.

**Algoritmo usado:** Ed25519 quando o WebCrypto do Chrome o expõe (Chrome 137+,
Secure Curves). Em Chrome alvo sem Ed25519, a extensão cai automaticamente para
**ECDSA P-256** e o dashboard mostra o algoritmo registrado. O harness abaixo
prova a escolha e o fallback com o mesmo WebCrypto:

```bash
~/.bun/bin/bun run extension/test/devicekey.harness.js
# primaryAlg: Ed25519, primaryPrivateExtractable: false,
# fallbackAlg: ECDSA-P256, fallbackPrivateExtractable: false
```

**Vários navegadores/perfis:** cada um tem seu próprio dispositivo. No dashboard,
**Ferramentas → Gerenciar navegadores pareados** lista nome, algoritmo, data de
pareamento, último uso e **data de expiração**, e permite revogar **um** sem
derrubar os outros. Revogar **apaga a linha/chave** do dispositivo (não só
marca) e mata os grants/sessões em voo. Um dispositivo sem uso por **90 dias
expira** e exige um novo código de pareamento.

**Esquecer pareamento:** na página de opções, o botão passa pelo service worker
e fecha a porta nativa na hora; a sessão autenticada não continua viva até o
worker morrer. Mudanças de pareamento no `chrome.storage.local` também resetam
a sessão (`storage.onChanged`).

> **Re-pareamento obrigatório ao subir da 0.3.0:** o protocolo v1 usava HMAC
> simétrico. A migração do banco apaga todos os dispositivos antigos (e o
> segredo HMAC) e a extensão apaga `lpDeviceSecret`; gere um novo código.

## Usar

1. Abra uma página **HTTPS** com login.
2. Clique no ícone do LocalPass.
3. Se o cofre estiver bloqueado, digite a senha mestra no popup (ela vai pelo socket
   nativo, nunca por HTTP).
4. Escolha a conta e clique **Fill**. O popup mostra se o preenchimento foi total ou
   **parcial** (ex.: campo de 2FA não encontrado) e fecha.

Para editar, excluir ou ver notas, use **Editar no dashboard**.

## Segurança e limites deste corte

- `match` é metadata-only: **nunca** devolve senha, segredo TOTP ou nota.
- `fill` cria um **grant de uso único** com TTL de 45 s, vinculado a origem + `tabId` +
  `frameId` + item + conta. O segredo só é devolvido no `redeem`, uma vez; replay e
  grant de outra aba/frame são negados.
- Preenchimento é bloqueado em `http://` por padrão; o content script roda só em
  `https://*/*` e só no frame principal.
- A UI de preenchimento é o popup da extensão (fora do DOM da página); a página não
  consegue disparar fill.
- O content script só aceita mensagem do próprio background, confere `location.origin`,
  HTTPS e frame principal.
- Pareamento: código de 8 dígitos gerado no dashboard **com step-up**, uso único;
  `allowed_origins` exato no manifest do host; `hello` recusa qualquer outra origem;
  `auth` exige nonce de uso único e **assinatura Ed25519/ECDSA P-256** verificada com a
  chave pública do dispositivo (o daemon nunca guarda segredo de dispositivo). Revogação
  **apaga** a linha do dispositivo; 90 dias sem uso expiram e exigem re-parear; replay de
  nonce/assinatura entre sessões é negado.
- Lock/revogação incrementam uma **geração**: um `unlock`, `pair` ou grant em voo não
  ressuscita sessão/credencial.
- Auto-lock: 15 min sem interação real; badge/match não renovam. Um salto de relógio
  do processo > 30 s (sleep do macOS) bloqueia na hora. Não usa app assinado/cgo.
- Auditoria local registra `device`, origem, item e resultado; nunca senha/TOTP/token.

### Desvios registrados (P1.1)

- **E2E adicional:** não há camada HPKE/Noise entre extensão e daemon neste corte. O
  canal é o Native Messaging do Chrome + unix socket 0600 do mesmo usuário; o segredo
  de preenchimento ainda atravessa esse canal local. A autenticação do dispositivo é
  por assinatura com chave pública (Ed25519/P-256), e a chave privada não-extraível fica
  no IndexedDB do perfil; E2E completo fica para quando houver chave no Keychain.
- **Ed25519 no Chrome:** depende do WebCrypto Secure Curves (Chrome 137+). Em versões
  anteriores a extensão registra e usa ECDSA P-256 como fallback; o daemon aceita os
  dois algoritmos. Se o IndexedDB for limpo, o pareamento se perde e exige novo código.
- **Touch ID:** fora deste corte (exige app assinado/cgo). O fallback é a senha mestra
  no popup.
- **Outros navegadores/SO:** só macOS + Chrome. Firefox/Safari/Edge/Brave e Linux ficam
  para depois; o manifest do host é específico do Chrome neste corte.

## Solução de problemas

- **"LocalPass offline" / `app_offline`:** o daemon não está rodando e o NMH não
  conseguiu iniciá-lo. Rode `./dist/localpass` (ou `serve --no-browser`) e tente de novo.
  O NMH tenta subir o daemon sozinho e registra o log em `~/.localpass/daemon.log`.
- **"Host nativo não encontrado":** rode `./dist/localpass install-native-host` e
  recarregue a extensão. Confirme o ID `eciaacfdmnhnhacfloaejhoclgpfnakc`.
- **Volta para Pair:** dispositivo revogado, expirado (90 dias sem uso) ou chave
  apagada do IndexedDB. Gere um novo código de pareamento.
- **"Cofre bloqueado":** desbloqueie no popup ou no dashboard.
- **"Recarregue a página":** a aba foi aberta antes de instalar/atualizar a extensão.
- **Preenchimento parcial:** a página não tinha campo de senha/OTP reconhecível; o popup
  informa exatamente o que faltou.
