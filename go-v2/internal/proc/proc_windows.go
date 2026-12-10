//go:build windows

package proc

import (
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type platformHandle struct {
	mu  sync.Mutex
	job windows.Handle
}

func (p *platformHandle) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job != 0 {
		_ = windows.CloseHandle(p.job)
		p.job = 0
	}
}

func (p *platformHandle) terminate(code uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job == 0 {
		return false
	}
	return windows.TerminateJobObject(p.job, code) == nil
}

func configureCmd(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NEW_PROCESS_GROUP
}

// attachPlatform creates a Windows Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// and assigns the child process to it so crashing/exiting the Bridge reaps the full tree.
func attachPlatform(cmd *exec.Cmd) platformHandle {
	if cmd == nil || cmd.Process == nil {
		return platformHandle{}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return platformHandle{}
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	var pinner runtime.Pinner
	pinner.Pin(&info)
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	pinner.Unpin()
	if err != nil {
		_ = windows.CloseHandle(job)
		return platformHandle{}
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return platformHandle{}
	}
	defer windows.CloseHandle(hProc)
	if err := windows.AssignProcessToJobObject(job, hProc); err != nil {
		_ = windows.CloseHandle(job)
		return platformHandle{}
	}
	return platformHandle{job: job}
}

func interruptProcess(m *Managed) bool {
	if m.PID <= 0 || m.Exited() {
		return false
	}
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(m.PID)) == nil
}

func terminateManaged(m *Managed, force bool) {
	if m.Exited() {
		return
	}
	if !force && m.PID > 0 {
		if windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(m.PID)) == nil {
			return
		}
	}
	if m.plat.terminate(1) {
		return
	}
	if m.Exited() {
		return
	}
	if m.PID > 0 {
		KillTreePID(m.PID, true)
	}
	if !m.Exited() && m.Cmd != nil && m.Cmd.Process != nil {
		_ = m.Cmd.Process.Kill()
	}
}

func terminatePID(pid int) {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.TerminateProcess(h, 1)
}

func KillTreePID(pid int, _ bool) {
	if pid <= 0 {
		return
	}
	parentCT := ProcessCreateTime(pid)
	procs := ListProcesses()
	children := map[int][]int{}
	for _, p := range procs {
		children[p.PPID] = append(children[p.PPID], p.PID)
	}
	seen := map[int]bool{pid: true}
	type node struct {
		pid      int
		parentCT *float64
	}
	var stack []node
	for _, c := range children[pid] {
		stack = append(stack, node{pid: c, parentCT: parentCT})
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[cur.pid] {
			continue
		}
		seen[cur.pid] = true
		childCT := ProcessCreateTime(cur.pid)
		// Guard against Windows non-reparented stale ParentProcessID reuse:
		// a genuine child cannot predate its parent.
		if cur.parentCT != nil && childCT != nil && *childCT < *cur.parentCT-0.01 {
			continue
		}
		terminatePID(cur.pid)
		for _, gc := range children[cur.pid] {
			stack = append(stack, node{pid: gc, parentCT: childCT})
		}
	}
	terminatePID(pid)
}

func PIDExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// Try query-only before concluding access-denied implies live elevated process.
			h2, err2 := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
			if err2 != nil {
				return errors.Is(err2, windows.ERROR_ACCESS_DENIED)
			}
			defer windows.CloseHandle(h2)
			var code uint32
			if err := windows.GetExitCodeProcess(h2, &code); err != nil {
				return false
			}
			const stillActive = 259
			return code == stillActive
		}
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	if code != stillActive {
		return false
	}
	ev, werr := windows.WaitForSingleObject(h, 0)
	if werr == nil && ev == windows.WAIT_OBJECT_0 {
		return false
	}
	return true
}

func ProcessImageName(pid int) *string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return nil
	}
	full := windows.UTF16ToString(buf[:size])
	if full == "" {
		return nil
	}
	base := filepath.Base(full)
	return &base
}

func ProcessCreateTime(pid int) *float64 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return nil
	}
	ns := creation.Nanoseconds()
	sec := float64(ns) / 1e9
	return &sec
}

func ListProcesses() []Info {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}
	var out []Info
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		out = append(out, Info{
			PID:  int(entry.ProcessID),
			PPID: int(entry.ParentProcessID),
			Name: name,
		})
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}
