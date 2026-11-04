package autostart

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const label = "com.localpass.app"

func Install() error {
	exe, err := installedBinary()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		return installDarwin(exe)
	case "windows":
		return installWindows(exe)
	case "linux":
		return installLinux(exe)
	default:
		return fmt.Errorf("sistema não suportado: %s", runtime.GOOS)
	}
}

func Uninstall() error {
	switch runtime.GOOS {
	case "darwin":
		return uninstallDarwin()
	case "windows":
		return uninstallWindows()
	case "linux":
		return uninstallLinux()
	default:
		return fmt.Errorf("sistema não suportado: %s", runtime.GOOS)
	}
}

func installedBinary() (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	src, err = filepath.EvalSymlinks(src)
	if err != nil {
		return "", err
	}
	dir, err := installDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	name := "localpass"
	if runtime.GOOS == "windows" {
		name = "localpass.exe"
	}
	dest := filepath.Join(dir, name)
	in, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, in, 0755); err != nil {
		return "", err
	}
	return dest, nil
}

func installDir() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Applications", "LocalPass"), nil
	case "windows":
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", fmt.Errorf("LOCALAPPDATA não definido")
		}
		return filepath.Join(base, "LocalPass"), nil
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".local", "share", "LocalPass"), nil
	}
}

func serveArgs(exe string) []string {
	return []string{exe, "serve", "--no-browser"}
}

func installDarwin(exe string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	args := serveArgs(exe)
	var argXML strings.Builder
	for _, a := range args {
		argXML.WriteString(fmt.Sprintf("    <string>%s</string>\n", escapeXML(a)))
	}
	content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, label, argXML.String(), logPath("localpass.log"), logPath("localpass.err.log"))
	if err := os.MkdirAll(filepath.Dir(plist), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(plist, []byte(content), 0644); err != nil {
		return err
	}
	_ = exec.Command("launchctl", "bootout", "gui/"+fmt.Sprint(os.Getuid()), plist).Run()
	out, err := exec.Command("launchctl", "bootstrap", "gui/"+fmt.Sprint(os.Getuid()), plist).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func uninstallDarwin() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	_ = exec.Command("launchctl", "bootout", "gui/"+fmt.Sprint(os.Getuid()), plist).Run()
	if err := os.Remove(plist); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func installWindows(exe string) error {
	startup, err := windowsStartupDir()
	if err != nil {
		return err
	}
	bat := filepath.Join(startup, "LocalPass.bat")
	line := fmt.Sprintf(`@echo off
start "" /B "%s" serve --no-browser
`, exe)
	if err := os.WriteFile(bat, []byte(line), 0644); err != nil {
		return err
	}
	return nil
}

func uninstallWindows() error {
	startup, err := windowsStartupDir()
	if err != nil {
		return err
	}
	bat := filepath.Join(startup, "LocalPass.bat")
	if err := os.Remove(bat); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func windowsStartupDir() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		return "", fmt.Errorf("APPDATA não definido")
	}
	return filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), nil
}

func installLinux(exe string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".config", "autostart")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	desktop := filepath.Join(dir, "localpass.desktop")
	content := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=LocalPass
Comment=Gerenciador de senhas local
Exec=%s serve --no-browser
Terminal=false
X-GNOME-Autostart-enabled=true
`, exe)
	if err := os.WriteFile(desktop, []byte(content), 0644); err != nil {
		return err
	}
	return nil
}

func uninstallLinux() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	desktop := filepath.Join(home, ".config", "autostart", "localpass.desktop")
	if err := os.Remove(desktop); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func logPath(name string) string {
	dir, err := installDir()
	if err != nil {
		return filepath.Join(os.TempDir(), name)
	}
	return filepath.Join(dir, name)
}

func escapeXML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
