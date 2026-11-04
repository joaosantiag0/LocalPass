package autostart

import (
	"os"
	"path/filepath"
	"runtime"
)

type Info struct {
	Enabled    bool   `json:"enabled"`
	Platform   string `json:"platform"`
	BinaryPath string `json:"binaryPath,omitempty"`
	ConfigPath string `json:"configPath,omitempty"`
}

func GetInfo() (Info, error) {
	cfg, enabled := configPath()
	bin := ""
	if dir, err := installDir(); err == nil {
		name := "localpass"
		if runtime.GOOS == "windows" {
			name = "localpass.exe"
		}
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			bin = p
		}
	}
	return Info{
		Enabled:    enabled,
		Platform:   runtime.GOOS,
		BinaryPath: bin,
		ConfigPath: cfg,
	}, nil
}

func configPath() (string, bool) {
	switch runtime.GOOS {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		p := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
		return p, fileExists(p)
	case "windows":
		startup, err := windowsStartupDir()
		if err != nil {
			return "", false
		}
		p := filepath.Join(startup, "LocalPass.bat")
		return p, fileExists(p)
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		p := filepath.Join(home, ".config", "autostart", "localpass.desktop")
		return p, fileExists(p)
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
