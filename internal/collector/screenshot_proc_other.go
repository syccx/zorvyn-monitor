//go:build !windows

package collector

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

func configureBrowserProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func shouldDisableBrowserSandbox() bool {
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}
