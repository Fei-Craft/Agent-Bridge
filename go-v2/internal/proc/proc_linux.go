//go:build linux

package proc

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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

func attachPlatform(_ *exec.Cmd) platformHandle {
	return platformHandle{}
}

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
		if err := syscall.Kill(-m.PID, sig); err == nil {
			return
		}
		if err := syscall.Kill(m.PID, sig); err == nil {
			return
		}
	}
	if m.Cmd != nil && m.Cmd.Process != nil {
		_ = m.Cmd.Process.Signal(sig)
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
	procs := ListProcesses()
	children := map[int][]int{}
	for _, p := range procs {
		children[p.PPID] = append(children[p.PPID], p.PID)
	}
	seen := map[int]bool{pid: true}
	stack := append([]int{}, children[pid]...)
	var desc []int
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[c] || c <= 1 {
			continue
		}
		seen[c] = true
		desc = append(desc, c)
		stack = append(stack, children[c]...)
	}
	for _, c := range desc {
		_ = syscall.Kill(c, sig)
	}
	// Signal the process group only when pid is genuinely its own group leader (and > 1).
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
	if err != nil && err != syscall.EPERM {
		return false
	}
	// Exclude zombies so dead unwaited processes don't look live.
	if raw, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); rerr == nil {
		if idx := bytes.LastIndexByte(raw, ')'); idx > 0 && idx+2 < len(raw) {
			fields := strings.Fields(string(raw[idx+2:]))
			if len(fields) > 0 && fields[0] == "Z" {
				return false
			}
		}
	}
	return true
}

func ProcessImageName(pid int) *string {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || exe == "" {
		return nil
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	base := filepath.Base(exe)
	return &base
}

const clockTickHz = 100.0

// linuxBootTime reads current btime from /proc/stat directly so transient errors
// never latch 0 permanently and NTP/VM clock steps stay consistent across sibling processes.
func linuxBootTime() float64 {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if v, perr := strconv.ParseFloat(strings.TrimSpace(line[6:]), 64); perr == nil && v > 0 {
				return v
			}
			break
		}
	}
	return 0
}

func ProcessCreateTime(pid int) *float64 {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil
	}
	idx := bytes.LastIndexByte(raw, ')')
	if idx < 0 || idx+2 >= len(raw) {
		return nil
	}
	fields := strings.Fields(string(raw[idx+2:]))
	// Field 22 (1-indexed) in /proc/<pid>/stat is starttime; after ") " index 0 is field 3 (state),
	// so field 22 is index 19.
	if len(fields) <= 19 {
		return nil
	}
	ticks, err := strconv.ParseFloat(fields[19], 64)
	if err != nil {
		return nil
	}
	btime := linuxBootTime()
	if btime <= 0 {
		return nil
	}
	ct := btime + ticks/clockTickHz
	return &ct
}

func ListProcesses() []Info {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]Info, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(e.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		rawStat, serr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if serr != nil {
			continue
		}
		openIdx := bytes.IndexByte(rawStat, '(')
		closeIdx := bytes.LastIndexByte(rawStat, ')')
		if openIdx < 0 || closeIdx <= openIdx || closeIdx+2 >= len(rawStat) {
			continue
		}
		name := string(rawStat[openIdx+1 : closeIdx])
		fields := strings.Fields(string(rawStat[closeIdx+2:]))
		if len(fields) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		var cmdline []string
		if rawCmd, cerr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); cerr == nil && len(rawCmd) > 0 {
			for _, part := range bytes.Split(bytes.TrimRight(rawCmd, "\x00"), []byte{0}) {
				cmdline = append(cmdline, string(part))
			}
		}
		out = append(out, Info{PID: pid, PPID: ppid, Name: name, Cmdline: cmdline})
	}
	return out
}
