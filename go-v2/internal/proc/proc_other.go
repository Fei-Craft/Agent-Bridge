//go:build (darwin && !cgo) || (!linux && !darwin && !windows)

package proc

import (
	"os/exec"
	"syscall"
)

type platformHandle struct{}

func (platformHandle) close() {}

func configureCmd(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func attachPlatform(_ *exec.Cmd) platformHandle { return platformHandle{} }

func interruptProcess(m *Managed) bool {
	if m.PID <= 1 {
		return false
	}
	if err := syscall.Kill(-m.PID, syscall.SIGINT); err == nil {
		return true
	}
	return syscall.Kill(m.PID, syscall.SIGINT) == nil
}

func terminateManaged(m *Managed, force bool) {
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	if m.PID > 1 {
		_ = syscall.Kill(-m.PID, sig)
		_ = syscall.Kill(m.PID, sig)
	}
}

func KillTreePID(pid int, force bool) {
	if pid <= 1 {
		return
	}
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid == pid {
		_ = syscall.Kill(-pid, sig)
	}
	_ = syscall.Kill(pid, sig)
}

func PIDExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func ProcessImageName(_ int) *string   { return nil }
func ProcessCreateTime(_ int) *float64 { return nil }
func ListProcesses() []Info            { return nil }
