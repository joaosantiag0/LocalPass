package nativehost

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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

func TestEnsurePrivateDirOnlyTightensWhatItCreates(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}

	// Diretório novo dentro de um pai compartilhado: é criado 0700 e o pai não
	// é tocado.
	fresh := filepath.Join(parent, "localpass")
	if err := EnsurePrivateDir(fresh); err != nil {
		t.Fatalf("diretório novo deveria ser criado: %v", err)
	}
	info, err := os.Stat(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0700 {
		t.Fatalf("diretório criado deveria ser 0700, está %o", perm)
	}
	pinfo, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if perm := pinfo.Mode().Perm(); perm != 0755 {
		t.Fatalf("pai compartilhado não deveria mudar de permissão: %o", perm)
	}

	// Diretório existente e largo (ex.: /tmp): erro claro e nenhum chmod.
	shared := filepath.Join(parent, "shared")
	if err := os.Mkdir(shared, 0755); err != nil {
		t.Fatal(err)
	}
	err = EnsurePrivateDir(shared)
	if err == nil {
		t.Fatal("diretório existente 0755 deveria ser recusado")
	}
	if !strings.Contains(err.Error(), "já existe com permissões") {
		t.Fatalf("erro deveria explicar o diretório compartilhado: %v", err)
	}
	sinfo, err := os.Stat(shared)
	if err != nil {
		t.Fatal(err)
	}
	if perm := sinfo.Mode().Perm(); perm != 0755 {
		t.Fatalf("EnsurePrivateDir não pode chmodar diretório alheio: %o", perm)
	}

	// Diretório existente já privado continua válido.
	if err := os.Chmod(shared, 0700); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(shared); err != nil {
		t.Fatalf("diretório 0700 deveria ser aceito: %v", err)
	}
}

func TestInstallAndUninstallManifestIdempotent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(NativeHostDirEnv, dir)

	m, err := BuildManifest("/tmp/localpass-nmh", DefaultExtensionID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := InstallManifest(m, false)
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
	if _, err := InstallManifest(m, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loaded), `"name": "`+HostName+`"`) {
		t.Fatalf("conteúdo inesperado: %s", loaded)
	}
	if _, removed, err := UninstallManifest(false); err != nil || !removed {
		t.Fatalf("uninstall: removed=%v err=%v", removed, err)
	}
	if _, removed, err := UninstallManifest(false); err != nil || removed {
		t.Fatalf("uninstall idempotente: removed=%v err=%v", removed, err)
	}
}

// Um manifest de outro host no caminho do LocalPass não é sobrescrito nem
// apagado sem --force; com --force o usuário assume a substituição.
func TestManifestForeignContentIsProtected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(NativeHostDirEnv, dir)
	path := filepath.Join(dir, HostName+".json")
	foreign := []byte(`{"name":"com.outro.vendor.host","description":"outro","path":"/usr/local/bin/outro","type":"stdio","allowed_origins":["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]}`)
	if err := os.WriteFile(path, foreign, 0600); err != nil {
		t.Fatal(err)
	}

	state, err := InspectManifest()
	if err != nil {
		t.Fatal(err)
	}
	if !state.Exists || state.Owned {
		t.Fatalf("manifest alheio mal classificado: %+v", state)
	}

	m, err := BuildManifest("/tmp/localpass-nmh", DefaultExtensionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallManifest(m, false); !errors.Is(err, ErrForeignManifest) {
		t.Fatalf("install deveria recusar manifest alheio: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("install sem --force alterou o manifest alheio: %v %q", err, got)
	}
	if _, _, err := UninstallManifest(false); !errors.Is(err, ErrForeignManifest) {
		t.Fatalf("uninstall deveria recusar manifest alheio: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("uninstall sem --force removeu o manifest alheio: %v", err)
	}

	if _, err := InstallManifest(m, true); err != nil {
		t.Fatalf("install --force deveria substituir: %v", err)
	}
	if _, removed, err := UninstallManifest(true); err != nil || !removed {
		t.Fatalf("uninstall --force: removed=%v err=%v", removed, err)
	}
}
