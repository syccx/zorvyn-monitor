//go:build windows

package collector

import (
	"os/exec"
	"strconv"
)

func configureBrowserProc(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}

func shouldDisableBrowserSandbox() bool {
	return false
}
