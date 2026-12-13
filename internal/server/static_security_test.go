package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/joaosantiago/localpass/internal/nativehost"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestP0DashboardStaticHasNoInlineHandlersOrPageStorage(t *testing.T) {
	app := readFile(t, "static/app.js")
	index := readFile(t, "static/index.html")

	for name, src := range map[string]string{"app.js": app, "index.html": index} {
		if strings.Contains(src, "onclick=") {
			t.Fatalf("%s ainda contém handler inline onclick=", name)
		}
		if strings.Contains(src, "escapeJs") {
			t.Fatalf("%s ainda usa escapeJs em atributo", name)
		}
		if strings.Contains(src, "sessionStorage") {
			t.Fatalf("%s não pode guardar token/segredo em sessionStorage", name)
		}
	}
	if !strings.Contains(index, `id="empty-create-btn"`) {
		t.Fatal("botão de criar item deveria ser ligado por addEventListener")
	}
	// Follow-up P0(b): semente TOTP não vai para value= antes de revelar.
	if strings.Contains(app, `value="${escapeAttr(t.secret`) || strings.Contains(app, `value="${escapeAttr(acc.totp`) {
		t.Fatal("semente TOTP não pode ir para value= antes do gesto de revelar")
	}
}

func TestP0ExtensionStaticHasNoVaultAccessOrPageSecrets(t *testing.T) {
	content := readFile(t, "../../extension/content.js")
	background := readFile(t, "../../extension/background.js")
	popup := readFile(t, "../../extension/popup.js")
	api := readFile(t, "../../extension/api.js")
	native := readFile(t, "../../extension/native.js")

	for name, src := range map[string]string{
		"content.js":    content,
		"background.js": background,
		"popup.js":      popup,
		"api.js":        api,
		"native.js":     native,
	} {
		if strings.Contains(src, "/api/") {
			t.Fatalf("%s não pode falar HTTP com /api", name)
		}
		if strings.Contains(src, "fetch(") {
			t.Fatalf("%s não pode usar fetch (a extensão é native-only)", name)
		}
	}
	if strings.Contains(background, "saveViaItemsApi") {
		t.Fatalf("background ainda contém saveViaItemsApi")
	}
	// Pode apenas remover a chave legada da 0.1.x; nunca gravar no storage da página.
	if strings.Contains(content, "sessionStorage.setItem") || strings.Contains(content, "localStorage.setItem") {
		t.Fatalf("content script não pode gravar segredo em storage da página")
	}
	if !strings.Contains(content, "__lp_pending_login__") {
		t.Fatalf("content script deve remover a chave legada __lp_pending_login__")
	}
	if strings.Contains(content, "shadowRoot") || strings.Contains(content, "attachShadow") {
		t.Fatalf("não deve existir UI em shadow root no DOM da página")
	}
	if strings.Contains(content, "/api/extension/match") || strings.Contains(content, "type: \"match\"") {
		t.Fatalf("content script não deve pedir match/senha")
	}
	if strings.Contains(popup, "value=\"") {
		t.Fatalf("popup não deve renderizar segredo em atributo value")
	}
	if !strings.Contains(background, "connectNative") && !strings.Contains(native, "connectNative") {
		t.Fatal("extensão deve falar pelo Native Messaging")
	}
}

func TestP1ShowAuthClosesDevicesModalAndClearsList(t *testing.T) {
	app := readFile(t, "static/app.js")
	start := strings.Index(app, "function showAuth(")
	if start < 0 {
		t.Fatal("showAuth não encontrado em app.js")
	}
	end := strings.Index(app[start:], "\nfunction showMain(")
	if end < 0 {
		t.Fatal("fim de showAuth não encontrado")
	}
	body := app[start : start+end]
	// O modal de dispositivos mostra nomes/datas de navegadores pareados; ele
	// não pode sobreviver ao lock/unlock nem deixar a lista residente no DOM.
	if !strings.Contains(body, "closeDevicesModal()") {
		t.Fatal("showAuth deveria fechar o modal de dispositivos")
	}
	if !strings.Contains(body, `$("devices-list").innerHTML = ""`) {
		t.Fatal("showAuth deveria limpar #devices-list")
	}
}

func TestP1ExtensionManifestNativeOnly(t *testing.T) {
	var manifest map[string]interface{}
	if err := json.Unmarshal([]byte(readFile(t, "../../extension/manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	key, _ := manifest["key"].(string)
	if key == "" {
		t.Fatal("manifest deveria ter key para ID estável")
	}
	// A key pública precisa derivar exatamente o ID fixo dos allowed_origins.
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("key não é base64: %v", err)
	}
	sum := sha256.Sum256(der)
	hexSum := fmt.Sprintf("%x", sum[:16])
	var id strings.Builder
	for _, c := range hexSum {
		var v int
		fmt.Sscanf(string(c), "%x", &v)
		id.WriteByte(byte('a' + v))
	}
	if id.String() != nativehost.DefaultExtensionID {
		t.Fatalf("ID derivado %q não bate com o embutido %q", id.String(), nativehost.DefaultExtensionID)
	}

	perms, _ := manifest["permissions"].([]interface{})
	hasNative := false
	hasScripting := false
	for _, p := range perms {
		if p == "nativeMessaging" {
			hasNative = true
		}
		if p == "scripting" {
			hasScripting = true
		}
	}
	if !hasNative {
		t.Fatal("manifest deveria pedir nativeMessaging")
	}
	if hasScripting {
		t.Fatal("permissão scripting não é usada")
	}
	hosts, _ := manifest["host_permissions"].([]interface{})
	if len(hosts) != 0 {
		t.Fatalf("manifest não pode ter host_permissions de loopback: %v", hosts)
	}
	raw, _ := json.Marshal(manifest["content_scripts"])
	if strings.Contains(string(raw), "http://*/*") {
		t.Fatal("content script não deve rodar em HTTP por padrão")
	}
}
