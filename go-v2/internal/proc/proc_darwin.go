//go:build darwin && cgo

package proc

/*
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

static int ab_proc_bsdinfo(int pid, int *out_ppid, int *out_status, double *out_ctime, char *out_name, int name_len) {
    struct proc_bsdinfo info;
    memset(&info, 0, sizeof(info));
    int ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info));
    if (ret < (int)sizeof(info)) {
        return -1;
    }
    if (out_ppid) {
        *out_ppid = (int)info.pbi_ppid;
    }
    if (out_status) {
        *out_status = (int)info.pbi_status;
    }
    if (out_ctime) {
        *out_ctime = (double)info.pbi_start_tvsec + ((double)info.pbi_start_tvusec / 1000000.0);
    }
    if (out_name && name_len > 0) {
        const char *src = info.pbi_name[0] ? info.pbi_name : info.pbi_comm;
        size_t src_cap = info.pbi_name[0] ? sizeof(info.pbi_name) : sizeof(info.pbi_comm);
        size_t n = strnlen(src, src_cap);
        if (n >= (size_t)name_len) {
            n = (size_t)(name_len - 1);
        }
        memcpy(out_name, src, n);
        out_name[n] = '\0';
    }
    return 0;
}

static int ab_proc_path(int pid, char *buf, int buf_len) {
    return proc_pidpath(pid, buf, (uint32_t)buf_len);
}

static int ab_list_pids(int **out_pids) {
    int cap = 256;
    for (int attempt = 0; attempt < 4; attempt++) {
        int needed = proc_listallpids(NULL, 0);
        if (needed <= 0) {
            return 0;
        }
        if (needed + 128 > cap) {
            cap = needed + 128;
        }
        int *buf = (int *)malloc((size_t)cap * sizeof(int));
        if (!buf) {
            return 0;
        }
        int count = proc_listallpids(buf, cap * (int)sizeof(int));
        if (count <= 0) {
            free(buf);
            return 0;
        }
        if (count < cap || attempt == 3) {
            *out_pids = buf;
            return count;
        }
        free(buf);
        cap = count * 2;
    }
    return 0;
}

static int ab_proc_args(int pid, char **out_buf, size_t *out_len) {
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz < sizeof(int) || sz > 1024 * 1024) {
        return -1;
    }
    char *buf = (char *)malloc(sz);
    if (!buf) {
        return -1;
    }
    if (sysctl(mib, 3, buf, &sz, NULL, 0) != 0 || sz < sizeof(int)) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_len = sz;
    return 0;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

const darwinZombieStatus = 5 // SZOMB in <sys/proc.h>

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
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[c] || c <= 1 {
			continue
		}
		seen[c] = true
		_ = syscall.Kill(c, sig)
		stack = append(stack, children[c]...)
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
	if err != nil && err != syscall.EPERM {
		return false
	}
	var status C.int
	if C.ab_proc_bsdinfo(C.int(pid), nil, &status, nil, nil, 0) == 0 && int(status) == darwinZombieStatus {
		return false
	}
	return true
}

func ProcessImageName(pid int) *string {
	var buf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	n := C.ab_proc_path(C.int(pid), &buf[0], C.int(len(buf)))
	if n <= 0 {
		return nil
	}
	full := C.GoStringN(&buf[0], n)
	base := filepath.Base(full)
	return &base
}

func ProcessCreateTime(pid int) *float64 {
	var ctime C.double
	if C.ab_proc_bsdinfo(C.int(pid), nil, nil, &ctime, nil, 0) != 0 {
		return nil
	}
	v := float64(ctime)
	return &v
}

func darwinCmdline(pid C.int) []string {
	var raw *C.char
	var sz C.size_t
	if C.ab_proc_args(pid, &raw, &sz) != 0 || raw == nil || sz < 4 {
		return nil
	}
	defer C.free(unsafe.Pointer(raw))
	data := C.GoBytes(unsafe.Pointer(raw), C.int(sz))
	if len(data) < 4 {
		return nil
	}
	argc := int(int32(binary.LittleEndian.Uint32(data[:4])))
	if argc <= 0 || argc > 1024 {
		return nil
	}
	rest := data[4:]
	// Skip exec_path and trailing NUL padding before argv[0].
	nul := bytes.IndexByte(rest, 0)
	if nul < 0 {
		return nil
	}
	rest = rest[nul+1:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	args := make([]string, 0, argc)
	for len(args) < argc && len(rest) > 0 {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			args = append(args, string(rest))
			break
		}
		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}
	return args
}

func ListProcesses() []Info {
	var raw *C.int
	count := int(C.ab_list_pids(&raw))
	if count <= 0 || raw == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(raw))
	pids := unsafe.Slice(raw, count)
	out := make([]Info, 0, count)
	var nameBuf [256]C.char
	var pathBuf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	for _, cpid := range pids {
		pid := int(cpid)
		if pid <= 0 {
			continue
		}
		var ppid C.int
		if C.ab_proc_bsdinfo(cpid, &ppid, nil, nil, &nameBuf[0], C.int(len(nameBuf))) != 0 {
			continue
		}
		name := C.GoString(&nameBuf[0])
		cmdline := darwinCmdline(cpid)
		if len(cmdline) == 0 {
			if plen := C.ab_proc_path(cpid, &pathBuf[0], C.int(len(pathBuf))); plen > 0 {
				p := C.GoStringN(&pathBuf[0], plen)
				cmdline = []string{p}
				if name == "" {
					name = filepath.Base(p)
				}
			}
		} else if name == "" {
			name = filepath.Base(cmdline[0])
		}
		out = append(out, Info{PID: pid, PPID: int(ppid), Name: name, Cmdline: cmdline})
	}
	return out
}
