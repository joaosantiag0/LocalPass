package server

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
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
}

func TestP0ExtensionStaticHasNoVaultAccessOrPageSecrets(t *testing.T) {
	content := readFile(t, "../../extension/content.js")
	background := readFile(t, "../../extension/background.js")
	popup := readFile(t, "../../extension/popup.js")
	api := readFile(t, "../../extension/api.js")

	for name, src := range map[string]string{
		"content.js":    content,
		"background.js": background,
		"popup.js":      popup,
		"api.js":        api,
	} {
		if strings.Contains(src, "/api/items") {
			t.Fatalf("%s não pode acessar /api/items", name)
		}
	}
	if strings.Contains(background, "saveViaItemsApi") {
		t.Fatalf("background ainda contém saveViaItemsApi")
	}
	if strings.Contains(api, "/api/vault/unlock") {
		t.Fatalf("extensão não pode desbloquear guardando token principal")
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
}

func TestP0ExtensionManifestRestricted(t *testing.T) {
	var manifest map[string]interface{}
	if err := json.Unmarshal([]byte(readFile(t, "../../extension/manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if _, ok := manifest["key"]; !ok {
		t.Fatal("manifest deveria ter key para ID estável")
	}
	perms, _ := manifest["permissions"].([]interface{})
	for _, p := range perms {
		if p == "scripting" {
			t.Fatal("permissão scripting não é usada")
		}
	}
	hosts, _ := manifest["host_permissions"].([]interface{})
	for _, h := range hosts {
		if h == "<all_urls>" {
			t.Fatal("host_permissions não deve incluir <all_urls>")
		}
	}
	raw, _ := json.Marshal(manifest["content_scripts"])
	if strings.Contains(string(raw), "http://*/*") {
		t.Fatal("content script não deve rodar em HTTP por padrão")
	}
}
