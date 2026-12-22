//go:build !windows

package nativehost

import (
	"os/exec"
	"syscall"
)

// configureDetachedProcess destaca o daemon em uma nova sessão no Unix.
func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
