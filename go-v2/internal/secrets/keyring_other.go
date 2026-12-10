//go:build !windows && !darwin && !linux

package secrets

type unavailableBackend struct{}

func defaultBackend() Backend { return &unavailableBackend{} }

func (u *unavailableBackend) Get(_, _ string) (string, error) { return "", ErrUnavailable }
func (u *unavailableBackend) Set(_, _, _ string) error        { return ErrUnavailable }
func (u *unavailableBackend) Delete(_, _ string) error        { return ErrUnavailable }
