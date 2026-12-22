package nativehost

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// HostName é o nome registrado pelo Chrome (e usado por
	// chrome.runtime.connectNative).
	HostName = "com.localpass.host"

	// DefaultExtensionID é o ID fixo derivado da chave pública em
	// extension/manifest.json. O manifest do host usa exatamente este ID.
	DefaultExtensionID = "eciaacfdmnhnhacfloaejhoclgpfnakc"

	// SocketEnv permite trocar o caminho do socket (testes e instalações
	// alternativas).
	SocketEnv = "LOCALPASS_SOCKET"

	// NativeHostDirEnv sobrescreve o diretório do manifest (testes).
	NativeHostDirEnv = "LOCALPASS_NATIVE_HOST_DIR"

	// DaemonPathEnv aponta o binário do daemon que o NMH sobe quando ele não
	// está rodando.
	DaemonPathEnv = "LOCALPASS_DAEMON"
)

// HostManifest é o JSON lido pelo Chrome no diretório NativeMessagingHosts.
type HostManifest struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Path           string   `json:"path"`
	Type           string   `json:"type"`
	AllowedOrigins []string `json:"allowed_origins"`
}

// BuildManifest monta o manifest apontando para nmhPath e permitindo apenas a
// origem exata da extensão.
func BuildManifest(nmhPath, extensionID string) (HostManifest, error) {
	nmhPath = strings.TrimSpace(nmhPath)
	if nmhPath == "" {
		return HostManifest{}, errors.New("caminho do binário NMH vazio")
	}
	if !filepath.IsAbs(nmhPath) {
		abs, err := filepath.Abs(nmhPath)
		if err != nil {
			return HostManifest{}, err
		}
		nmhPath = abs
	}
	origin := ExtensionOrigin(extensionID)
	if origin == "" {
		return HostManifest{}, fmt.Errorf("ID de extensão inválido: %q", extensionID)
	}
	return HostManifest{
		Name:           HostName,
		Description:    "LocalPass native messaging host",
		Path:           nmhPath,
		Type:           "stdio",
		AllowedOrigins: []string{origin + "/"},
	}, nil
}

// MarshalManifest devolve JSON indentado com newline final.
func MarshalManifest(m HostManifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ChromeNativeHostsDir devolve o diretório de manifests do Chrome no macOS.
// Outros navegadores/SOs ficam para um corte posterior (ver README).
func ChromeNativeHostsDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv(NativeHostDirEnv)); override != "" {
		return override, nil
	}
	if runtime.GOOS != "darwin" {
		return "", errors.New("install-native-host neste corte suporta apenas macOS + Chrome")
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(config, "Google", "Chrome", "NativeMessagingHosts"), nil
}

// ManifestPath é o arquivo final do host.
func ManifestPath() (string, error) {
	dir, err := ChromeNativeHostsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, HostName+".json"), nil
}

// ErrForeignManifest indica que já existe um manifest de Native Messaging no
// caminho do LocalPass que não foi escrito pelo LocalPass. Sem --force, nem
// install nem uninstall tocam nele.
var ErrForeignManifest = errors.New("manifest de Native Messaging existente não pertence ao LocalPass")

// ManifestState descreve o arquivo existente antes de instalar/remover.
type ManifestState struct {
	Path     string
	Exists   bool
	Owned    bool
	Manifest *HostManifest
}

// InspectManifest lê (sem modificar) o manifest do host no caminho do Chrome e
// diz se ele pertence ao LocalPass. JSON inválido conta como alheio.
func InspectManifest() (ManifestState, error) {
	path, err := ManifestPath()
	if err != nil {
		return ManifestState{}, err
	}
	state := ManifestState{Path: path}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return state, err
	}
	state.Exists = true
	var m HostManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return state, nil
	}
	state.Manifest = &m
	state.Owned = m.Name == HostName
	return state, nil
}

// InstallManifest grava o manifest de forma atômica e idempotente. Sem force,
// um manifest existente que não seja do LocalPass é recusado intacto.
func InstallManifest(manifest HostManifest, force bool) (string, error) {
	state, err := InspectManifest()
	if err != nil {
		return "", err
	}
	if state.Exists && !state.Owned && !force {
		return state.Path, fmt.Errorf("%w: %s (use --force para substituir)", ErrForeignManifest, state.Path)
	}
	raw, err := MarshalManifest(manifest)
	if err != nil {
		return "", err
	}
	path := state.Path
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), HostName+".*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	return path, nil
}

// UninstallManifest remove o manifest. Devolve removed=false quando ele não
// existia (uninstall idempotente). Sem force, só apaga manifest do LocalPass.
func UninstallManifest(force bool) (path string, removed bool, err error) {
	state, err := InspectManifest()
	if err != nil {
		return "", false, err
	}
	path = state.Path
	if !state.Exists {
		return path, false, nil
	}
	if !state.Owned && !force {
		return path, false, fmt.Errorf("%w: %s (use --force para remover)", ErrForeignManifest, path)
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return path, false, nil
		}
		return path, false, err
	}
	return path, true, nil
}

// DefaultSocketPath devolve $LOCALPASS_SOCKET ou ~/.localpass/localpass.sock.
func DefaultSocketPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv(SocketEnv)); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".localpass", "localpass.sock"), nil
}

// EnsurePrivateDir garante um diretório 0700 para o socket. Só aperta as
// permissões do diretório quando ele é criado aqui: um pai compartilhado que já
// existia (ex.: /tmp, ~/Downloads, ~/.localpass de outra instalação) nunca é
// chmodado às escondidas — nesse caso o erro pede um diretório privado. O
// MkdirAll já cria com 0700; o Stat final confirma, sem afrouxar nem apertar
// nada que não seja nosso.
func EnsurePrivateDir(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("%s não é um diretório", dir)
		}
		if perm := info.Mode().Perm(); perm&0077 != 0 {
			return fmt.Errorf(
				"%s já existe com permissões %o e não foi criado pelo LocalPass; recusei alterar um diretório compartilhado. Use um diretório privado (ex.: ~/.localpass) ou rode `chmod 700 %s`",
				dir, perm, dir,
			)
		}
		return nil
	case !os.IsNotExist(err):
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err = os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s não é um diretório", dir)
	}
	// Se outra instância criou o diretório entre o Stat e o MkdirAll, ele pode
	// ter vindo com permissões largas: falha em vez de chmodar o diretório dela.
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		return fmt.Errorf("%s foi criado concorrentemente com permissões %o; não vou alterar um diretório que não criei", dir, perm)
	}
	return nil
}

// ResolveNMHPath encontra o binário do host: $LOCALPASS_NMH, o diretório do
// executável atual, ou o PATH.
func ResolveNMHPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv("LOCALPASS_NMH")); override != "" {
		return override, nil
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "localpass-nmh")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	if candidate, err := exec.LookPath("localpass-nmh"); err == nil {
		return candidate, nil
	}
	return "", errors.New("localpass-nmh não encontrado; compile com `make build` ou defina LOCALPASS_NMH")
}

// ResolveDaemonPath encontra o binário `localpass`: $LOCALPASS_DAEMON, o
// diretório do NMH, ou o PATH.
func ResolveDaemonPath(nmhPath string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(DaemonPathEnv)); override != "" {
		return override, nil
	}
	if nmhPath != "" {
		candidate := filepath.Join(filepath.Dir(nmhPath), "localpass")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	if candidate, err := exec.LookPath("localpass"); err == nil {
		return candidate, nil
	}
	return "", errors.New("binário localpass não encontrado; defina LOCALPASS_DAEMON")
}
