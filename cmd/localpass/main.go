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

	"github.com/joaosantiago/localpass/internal/autostart"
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

No app: Ferramentas → Iniciar com o sistema

Variáveis:
  LOCALPASS_DB               Caminho do vault.db
  LOCALPASS_ADDR             Endereço (padrão 127.0.0.1:17890; não-loopback é recusado)
  LOCALPASS_ALLOW_NONLOOPBACK=1  Permite endereço não-loopback (não recomendado)
  LOCALPASS_EXTENSION_ID     ID/origem exata da extensão permitida no pareamento`)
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

	handler := server.New(v).Handler()
	fmt.Println("Cofre:", path)
	info, _ := autostart.GetInfo()
	if !info.Enabled {
		fmt.Println("Início no boot: execute «localpass boot on» ou use Ferramentas no app")
	}
	if !*noBrowser {
		openBrowser("http://" + addr)
	}

	if strings.HasPrefix(addr, "127.0.0.1:") {
		port := strings.TrimPrefix(addr, "127.0.0.1:")
		ln4, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("LocalPass em http://127.0.0.1:" + port)
		ln6, err6 := net.Listen("tcp", "[::1]:"+port)
		if err6 == nil {
			fmt.Println("LocalPass em http://localhost:" + port)
			go func() {
				_ = http.Serve(ln6, handler)
			}()
		}
		if err := http.Serve(ln4, handler); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
		return
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("LocalPass em http://" + ln.Addr().String())
	if err := http.Serve(ln, handler); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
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
