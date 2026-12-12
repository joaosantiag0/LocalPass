package nativehost

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const (
	daemonStartupTimeout = 10 * time.Second
	dialProbeTimeout     = 300 * time.Millisecond
)

// RunBridge é o corpo do cmd/localpass-nmh: conecta ao socket do daemon (subindo
// o daemon se preciso) e repassa frames entre o Chrome (stdin/stdout) e o
// socket, sem interpretar o conteúdo.
func RunBridge(stdin io.Reader, stdout io.Writer) error {
	socketPath, err := DefaultSocketPath()
	if err != nil {
		return writeOffline(stdout, err)
	}
	if err := EnsurePrivateDir(filepath.Dir(socketPath)); err != nil {
		return writeOffline(stdout, err)
	}

	conn, err := dialSocket(socketPath)
	if err != nil {
		// Daemon ausente: tenta subir o mesmo binário no modo serve, sem abrir
		// navegador, e espera o socket aparecer.
		if startErr := startDaemon(socketPath); startErr != nil {
			return writeOffline(stdout, fmt.Errorf("%v; não foi possível iniciar o LocalPass: %w", err, startErr))
		}
		conn, err = waitForSocket(socketPath, daemonStartupTimeout)
		if err != nil {
			return writeOffline(stdout, err)
		}
	}
	defer conn.Close()

	errCh := make(chan error, 2)
	go relayFrames(conn, stdin, errCh)
	go relayFrames(stdout, conn, errCh)
	<-errCh
	// Fecha o outro lado para encerrar o relay restante.
	conn.Close()
	return nil
}

func writeOffline(stdout io.Writer, cause error) error {
	_ = WriteJSON(stdout, Envelope{
		Type:  "fatal",
		Code:  "app_offline",
		Error: "O app LocalPass não está respondendo. Abra o LocalPass e tente novamente. Detalhe: " + cause.Error(),
	})
	return nil
}

func dialSocket(path string) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", path, dialProbeTimeout)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func waitForSocket(path string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := dialSocket(path)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		time.Sleep(80 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("timeout")
	}
	return nil, fmt.Errorf("daemon não abriu o socket %s a tempo: %w", path, lastErr)
}

// startDaemon inicia `localpass serve --no-browser` destacado do NMH, com o
// mesmo caminho de socket. O log fica em ~/.localpass/daemon.log (0600).
func startDaemon(socketPath string) error {
	nmhPath, _ := os.Executable()
	daemonPath, err := ResolveDaemonPath(nmhPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(socketPath)
	logPath := filepath.Join(dir, "daemon.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := exec.Command(daemonPath, "serve", "--no-browser")
	cmd.Env = append(os.Environ(), SocketEnv+"="+socketPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// O daemon é independente do processo do NMH (que o Chrome encerra quando a
	// extensão desconecta).
	_ = cmd.Process.Release()
	return nil
}

// relayFrames copia frames sem decodificar. Um erro de framing encerra a
// conexão (e o Chrome mostra "native host has exited" em vez de receber lixo).
func relayFrames(dst io.Writer, src io.Reader, errCh chan<- error) {
	for {
		frame, err := ReadFrame(src)
		if err != nil {
			errCh <- err
			return
		}
		if err := WriteFrame(dst, frame); err != nil {
			errCh <- err
			return
		}
	}
}
