package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/joaosantiago/localpass/internal/autostart"
	"github.com/joaosantiago/localpass/internal/nativehost"
	"github.com/joaosantiago/localpass/internal/server"
	"github.com/joaosantiago/localpass/internal/vault"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install":
			if err := autostart.Install(); err != nil {
				log.Fatal(err)
			}
			info, _ := autostart.GetInfo()
			printAutostartInfo("Início no boot ativado. " + statusLine(info))
			return
		case "uninstall":
			if err := autostart.Uninstall(); err != nil {
				log.Fatal(err)
			}
			printAutostartInfo("Início no boot desativado.")
			return
		case "boot":
			handleBoot(os.Args[2:])
			return
		case "serve":
			runServer(os.Args[2:])
			return
		case "install-native-host":
			if err := installNativeHost(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			return
		case "uninstall-native-host":
			if err := uninstallNativeHost(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			return
		case "help", "-h", "--help":
			printHelp()
			return
		}
	}
	runServer(nil)
}

func handleBoot(args []string) {
	if len(args) == 0 || args[0] == "status" {
		info, err := autostart.GetInfo()
		if err != nil {
			log.Fatal(err)
		}
		printAutostartInfo(statusLine(info))
		return
	}
	switch args[0] {
	case "on", "enable", "install":
		if err := autostart.Install(); err != nil {
			log.Fatal(err)
		}
		info, _ := autostart.GetInfo()
		printAutostartInfo("Início no boot ativado. " + statusLine(info))
	case "off", "disable", "uninstall":
		if err := autostart.Uninstall(); err != nil {
			log.Fatal(err)
		}
		printAutostartInfo("Início no boot desativado.")
	default:
		log.Fatalf("uso: localpass boot [on|off|status]")
	}
}

func statusLine(info autostart.Info) string {
	if info.Enabled {
		return fmt.Sprintf("Ativo — abra http://127.0.0.1:17890 após ligar o PC (%s)", info.BinaryPath)
	}
	return "Inativo"
}

func printAutostartInfo(msg string) {
	fmt.Println(msg)
	info, err := autostart.GetInfo()
	if err == nil && info.ConfigPath != "" {
		fmt.Println("Config:", info.ConfigPath)
	}
}

func printHelp() {
	fmt.Println(`LocalPass — cofre local

Uso:
  localpass              Inicia o servidor e abre o navegador
  localpass serve        Servidor (--no-browser para não abrir o navegador)
  localpass boot on      Copia o executável e inicia com o sistema
  localpass boot off     Remove do início automático
  localpass boot status  Mostra se o boot está ativo
  localpass install-native-host    Instala o host do Chrome (Native Messaging)
  localpass uninstall-native-host  Remove o host do Chrome
      --dry-run                    Mostra o que seria feito, sem gravar/apagar
      --force                      Assume a substituição/remoção de manifest alheio

No app: Ferramentas → Iniciar com o sistema

Variáveis:
  LOCALPASS_DB               Caminho do vault.db
  LOCALPASS_ADDR             Endereço (padrão 127.0.0.1:17890; não-loopback é recusado)
  LOCALPASS_ALLOW_NONLOOPBACK=1  Permite endereço não-loopback (não recomendado)
  LOCALPASS_EXTENSION_ID     ID/origem exata da extensão permitida no pareamento
  LOCALPASS_SOCKET           Socket do Native Messaging (padrão ~/.localpass/localpass.sock)`)
}

func runServer(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	noBrowser := fs.Bool("no-browser", false, "não abrir o navegador ao iniciar")
	_ = fs.Parse(args)

	path, err := vault.DefaultPath()
	if err != nil {
		log.Fatal(err)
	}
	if p := os.Getenv("LOCALPASS_DB"); p != "" {
		path = p
	}

	v, err := vault.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	addr := "127.0.0.1:17890"
	if a := os.Getenv("LOCALPASS_ADDR"); a != "" {
		addr = a
	}
	if !isLoopbackAddr(addr) && os.Getenv("LOCALPASS_ALLOW_NONLOOPBACK") != "1" {
		log.Fatalf("LOCALPASS_ADDR=%q não é loopback; use LOCALPASS_ALLOW_NONLOOPBACK=1 para assumir o risco", addr)
	}

	srv := server.New(v)
	defer srv.Close()
	if socketPath, err := nativehost.DefaultSocketPath(); err != nil {
		log.Printf("aviso: caminho do socket nativo indisponível: %v", err)
	} else if ln, err := srv.ListenUnix(socketPath); err != nil {
		// O HTTP continua funcionando (dashboard); a extensão mostra app_offline.
		log.Printf("aviso: socket Native Messaging indisponível (%v); a extensão não vai conectar", err)
	} else {
		defer os.Remove(socketPath)
		defer ln.Close()
		go srv.ServeNative(ln)
		fmt.Println("Native Messaging:", socketPath)
	}
	handler := srv.Handler()
	fmt.Println("Cofre:", path)
	info, _ := autostart.GetInfo()
	if !info.Enabled {
		fmt.Println("Início no boot: execute «localpass boot on» ou use Ferramentas no app")
	}

	open := func(url string) {}
	if !*noBrowser {
		open = openBrowser
	}
	if err := serveHTTP(addr, handler, open); err != nil {
		log.Fatal(err)
	}
}

// serveHTTP só abre o navegador depois que o net.Listen teve sucesso; assim
// uma porta ocupada nunca leva a uma página de outro processo pedindo a senha.
func serveHTTP(addr string, handler http.Handler, openBrowserFn func(string)) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if strings.HasPrefix(addr, "127.0.0.1:") {
		port := strings.TrimPrefix(addr, "127.0.0.1:")
		ln4, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		defer ln4.Close()
		fmt.Println("LocalPass em http://127.0.0.1:" + port)
		ln6, err6 := net.Listen("tcp", "[::1]:"+port)
		if err6 == nil {
			defer ln6.Close()
			fmt.Println("LocalPass em http://localhost:" + port)
			go func() {
				_ = srv.Serve(ln6)
			}()
		} else {
			log.Printf("aviso: [::1]:%s indisponível (%v); seguindo somente em 127.0.0.1", port, err6)
		}
		openBrowserFn("http://127.0.0.1:" + port)
		if err := srv.Serve(ln4); err != nil && err != http.ErrServerClosed {
			return err
		}
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("LocalPass em http://" + ln.Addr().String())
	openBrowserFn("http://" + ln.Addr().String())
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// installNativeHost escreve o manifest de Native Messaging do Chrome em
// ~/Library/Application Support/Google/Chrome/NativeMessagingHosts.
func installNativeHost(args []string) error {
	fs := flag.NewFlagSet("install-native-host", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "mostra o manifest e o caminho sem gravar")
	force := fs.Bool("force", false, "substitui um manifest existente que não seja do LocalPass")
	nmhPath := fs.String("nmh-path", "", "caminho explícito do binário localpass-nmh")
	extensionID := fs.String("extension-id", "", "ID fixo da extensão (padrão: ID embutido)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	id := strings.TrimSpace(*extensionID)
	if id == "" {
		if env := strings.TrimSpace(os.Getenv("LOCALPASS_EXTENSION_ID")); env != "" {
			if origin := nativehost.NormalizeOrigin(env); origin != "" {
				id = strings.TrimPrefix(origin, "chrome-extension://")
			}
		}
	}
	if id == "" {
		id = nativehost.DefaultExtensionID
	}
	if !nativehost.ValidateExtensionID(id) {
		return fmt.Errorf("ID de extensão inválido: %q", id)
	}

	resolved := strings.TrimSpace(*nmhPath)
	if resolved == "" {
		var err error
		resolved, err = nativehost.ResolveNMHPath()
		if err != nil {
			return err
		}
	}
	manifest, err := nativehost.BuildManifest(resolved, id)
	if err != nil {
		return err
	}
	state, err := nativehost.InspectManifest()
	if err != nil {
		return err
	}
	if state.Exists && !state.Owned && !*force {
		return fmt.Errorf("%w: %s (use --force para substituir)", nativehost.ErrForeignManifest, state.Path)
	}
	raw, err := nativehost.MarshalManifest(manifest)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Println("Manifest (dry-run), alvo:", state.Path)
		if state.Exists && state.Owned {
			fmt.Println("Substituiria o manifest do LocalPass existente.")
		}
		fmt.Print(string(raw))
		return nil
	}
	path, err := nativehost.InstallManifest(manifest, *force)
	if err != nil {
		return err
	}
	fmt.Println("Host nativo instalado:", path)
	fmt.Println("Extensão permitida: chrome-extension://" + id + "/")
	fmt.Println("Binário NMH:", manifest.Path)
	fmt.Println("Recarregue a extensão no Chrome (chrome://extensions) e pareie de novo.")
	return nil
}

// uninstallNativeHost remove o manifest, nunca no dry-run e nunca um arquivo
// que não seja do LocalPass (salvo --force).
func uninstallNativeHost(args []string) error {
	fs := flag.NewFlagSet("uninstall-native-host", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "mostra o que seria removido sem apagar nada")
	force := fs.Bool("force", false, "remove um manifest existente que não seja do LocalPass")
	if err := fs.Parse(args); err != nil {
		return err
	}

	state, err := nativehost.InspectManifest()
	if err != nil {
		return err
	}
	if !state.Exists {
		fmt.Println("Host nativo não estava instalado:", state.Path)
		return nil
	}
	if !state.Owned && !*force {
		return fmt.Errorf("%w: %s (use --force para remover)", nativehost.ErrForeignManifest, state.Path)
	}
	if *dryRun {
		fmt.Println("Removeria o host nativo (dry-run):", state.Path)
		fmt.Println("Nada foi apagado.")
		return nil
	}
	path, removed, err := nativehost.UninstallManifest(*force)
	if err != nil {
		return err
	}
	if removed {
		fmt.Println("Host nativo removido:", path)
	} else {
		fmt.Println("Host nativo não estava instalado:", path)
	}
	return nil
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if cmd != nil {
		_ = cmd.Start()
	}
}
