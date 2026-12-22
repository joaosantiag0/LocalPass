//go:build windows

package nativehost

import (
	"os/exec"
	"syscall"
)

// configureDetachedProcess cria o daemon em um novo grupo de processos no
// Windows, para que ele não seja encerrado junto com o Native Messaging Host.
func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}
