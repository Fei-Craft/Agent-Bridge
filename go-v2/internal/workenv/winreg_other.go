//go:build !windows

package workenv

func ReadWindowsUserEnv() map[string]string        { return map[string]string{} }
func ReadWindowsMachineEnv() map[string]string     { return map[string]string{} }
func ReadInternetSettingsProxy() map[string]string { return map[string]string{} }
