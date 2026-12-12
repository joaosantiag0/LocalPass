package nativehost

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildManifestExactOrigin(t *testing.T) {
	m, err := BuildManifest("/tmp/localpass-nmh", DefaultExtensionID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != HostName || m.Type != "stdio" || m.Path != "/tmp/localpass-nmh" {
		t.Fatalf("manifest inesperado: %+v", m)
	}
	want := "chrome-extension://" + DefaultExtensionID + "/"
	if len(m.AllowedOrigins) != 1 || m.AllowedOrigins[0] != want {
		t.Fatalf("allowed_origins deveria ser exatamente %q: %v", want, m.AllowedOrigins)
	}
	if _, err := BuildManifest("/tmp/x", "curto"); err == nil {
		t.Fatal("ID inválido deveria falhar")
	}
}

func TestManifestKeyDerivesFixedExtensionID(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "extension", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(manifest.Key)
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
	if id.String() != DefaultExtensionID {
		t.Fatalf("ID derivado %q != %q", id.String(), DefaultExtensionID)
	}
	if !ValidateExtensionID(DefaultExtensionID) {
		t.Fatal("DefaultExtensionID inválido")
	}
}

func TestInstallAndUninstallManifestIdempotent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(NativeHostDirEnv, dir)

	m, err := BuildManifest("/tmp/localpass-nmh", DefaultExtensionID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := InstallManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, HostName+".json") {
		t.Fatalf("path inesperado: %s", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("manifest deveria ser 0600, está %o", info.Mode().Perm())
	}
	// Idempotente: reescrever não falha e mantém o conteúdo.
	if _, err := InstallManifest(m); err != nil {
		t.Fatal(err)
	}
	loaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loaded), `"name": "`+HostName+`"`) {
		t.Fatalf("conteúdo inesperado: %s", loaded)
	}
	if _, removed, err := UninstallManifest(); err != nil || !removed {
		t.Fatalf("uninstall: removed=%v err=%v", removed, err)
	}
	if _, removed, err := UninstallManifest(); err != nil || removed {
		t.Fatalf("uninstall idempotente: removed=%v err=%v", removed, err)
	}
}
