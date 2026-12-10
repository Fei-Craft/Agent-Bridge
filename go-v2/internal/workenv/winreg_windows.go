//go:build windows

package workenv

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

func readRegistryEnv(root registry.Key, subkey string) map[string]string {
	key, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE)
	if err != nil {
		return map[string]string{}
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return map[string]string{}
	}
	out := map[string]string{}
	for _, name := range names {
		val, valType, err := key.GetStringValue(name)
		if err != nil {
			continue
		}
		if valType == registry.EXPAND_SZ {
			if expanded, eerr := registry.ExpandString(val); eerr == nil {
				val = expanded
			}
		}
		if strings.TrimSpace(val) != "" {
			out[name] = val
		}
	}
	return out
}

func ReadWindowsUserEnv() map[string]string {
	return readRegistryEnv(registry.CURRENT_USER, `Environment`)
}

func ReadWindowsMachineEnv() map[string]string {
	return readRegistryEnv(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)
}

func ReadInternetSettingsProxy() map[string]string {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return map[string]string{}
	}
	defer key.Close()
	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enable == 0 {
		return map[string]string{}
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return map[string]string{}
	}
	out := ParseWinInetProxyServer(server)
	if override, _, oerr := key.GetStringValue("ProxyOverride"); oerr == nil && strings.TrimSpace(override) != "" {
		if noProxy := parseWinInetProxyOverride(override); noProxy != "" {
			out["NO_PROXY"] = noProxy
		}
	}
	return out
}
