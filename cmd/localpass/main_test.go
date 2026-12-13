package main

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/joaosantiago/localpass/internal/nativehost"
)

// A4: se o Listen falhar (porta ocupada), o navegador não pode ser aberto.
func TestServeHTTPDoesNotOpenBrowserWhenPortIsBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	called := false
	err = serveHTTP(ln.Addr().String(), http.NewServeMux(), func(string) { called = true })
	if err == nil {
		t.Fatal("esperava erro de Listen com a porta ocupada")
	}
	if called {
		t.Fatal("navegador foi aberto antes/depois de um Listen que falhou")
	}
}

func installTestManifest(t *testing.T, dir string) string {
	t.Helper()
	t.Setenv(nativehost.NativeHostDirEnv, dir)
	m, err := nativehost.BuildManifest(filepath.Join(dir, "localpass-nmh"), nativehost.DefaultExtensionID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := nativehost.InstallManifest(m, false)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// uninstall --dry-run não pode apagar o manifest.
func TestUninstallNativeHostDryRunKeepsManifest(t *testing.T) {
	dir := t.TempDir()
	path := installTestManifest(t, dir)

	if err := uninstallNativeHost([]string{"--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("dry-run removeu o manifest: %v", err)
	}

	if err := uninstallNativeHost(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("uninstall normal deveria remover: %v", err)
	}
}

// install/uninstall não tocam num manifest que não seja do LocalPass sem --force.
func TestNativeHostRefusesForeignManifestWithoutForce(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(nativehost.NativeHostDirEnv, dir)
	path := filepath.Join(dir, nativehost.HostName+".json")
	foreign := []byte(`{"name":"com.outro.vendor.host","description":"outro","path":"/usr/local/bin/outro","type":"stdio","allowed_origins":["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]}`)
	if err := os.WriteFile(path, foreign, 0600); err != nil {
		t.Fatal(err)
	}

	if err := installNativeHost([]string{"--nmh-path", filepath.Join(dir, "localpass-nmh")}); !errors.Is(err, nativehost.ErrForeignManifest) {
		t.Fatalf("install deveria recusar manifest alheio: %v", err)
	}
	if err := uninstallNativeHost(nil); !errors.Is(err, nativehost.ErrForeignManifest) {
		t.Fatalf("uninstall deveria recusar manifest alheio: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("manifest alheio foi alterado: %v %q", err, got)
	}
}
