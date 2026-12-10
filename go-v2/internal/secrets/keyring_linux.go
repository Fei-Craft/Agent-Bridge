//go:build linux

package secrets

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	ssBusName     = "org.freedesktop.secrets"
	ssServicePath = dbus.ObjectPath("/org/freedesktop/secrets")
	ssDefaultColl = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	ssServiceIf   = "org.freedesktop.Secret.Service"
	ssCollIf      = "org.freedesktop.Secret.Collection"
	ssItemIf      = "org.freedesktop.Secret.Item"
	ssSessionIf   = "org.freedesktop.Secret.Session"
	ssPromptIf    = "org.freedesktop.Secret.Prompt"
	ssCallTimeout = 5 * time.Second
)

type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type linuxSecretService struct{}

func defaultBackend() Backend {
	return &linuxSecretService{}
}

func hasSessionBus() bool {
	if addr := strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")); addr != "" {
		return !strings.HasPrefix(addr, "autolaunch:")
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		if st, err := os.Stat(filepath.Join(xdg, "bus")); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func dismissPrompt(conn *dbus.Conn, prompt dbus.ObjectPath) {
	if prompt == "" || prompt == "/" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = conn.Object(ssBusName, prompt).CallWithContext(ctx, ssPromptIf+".Dismiss", 0).Err
}

func (l *linuxSecretService) open() (*dbus.Conn, dbus.ObjectPath, error) {
	if !hasSessionBus() {
		return nil, "", ErrUnavailable
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssCallTimeout)
	defer cancel()
	svc := conn.Object(ssBusName, ssServicePath)
	var out dbus.Variant
	var session dbus.ObjectPath
	call := svc.CallWithContext(ctx, ssServiceIf+".OpenSession", 0, "plain", dbus.MakeVariant(""))
	if err := call.Store(&out, &session); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return conn, session, nil
}

func closeSession(conn *dbus.Conn, session dbus.ObjectPath) {
	if session != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = conn.Object(ssBusName, session).CallWithContext(ctx, ssSessionIf+".Close", 0).Err
		cancel()
	}
	_ = conn.Close()
}

func attrsFor(service, name string) map[string]string {
	return map[string]string{
		"application": "agent-bridge",
		"service":     service,
		"username":    name,
	}
}

// searchAll returns all matching unlocked items (attempting non-interactive Unlock on locked items),
// placing Go v2 items ("application": "agent-bridge") ahead of legacy Python secretstorage items.
func (l *linuxSecretService) searchAll(conn *dbus.Conn, service, name string) ([]dbus.ObjectPath, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ssCallTimeout)
	defer cancel()
	svc := conn.Object(ssBusName, ssServicePath)
	var unlocked, locked []dbus.ObjectPath
	err := svc.CallWithContext(ctx, ssServiceIf+".SearchItems", 0, map[string]string{
		"service":  service,
		"username": name,
	}).Store(&unlocked, &locked)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	hadPrompt := false
	if len(locked) > 0 {
		var nowUnlocked []dbus.ObjectPath
		var prompt dbus.ObjectPath
		uerr := svc.CallWithContext(ctx, ssServiceIf+".Unlock", 0, locked).Store(&nowUnlocked, &prompt)
		if prompt != "" && prompt != "/" {
			dismissPrompt(conn, prompt)
			hadPrompt = true
		}
		if uerr == nil {
			unlocked = append(unlocked, nowUnlocked...)
		}
	}
	if len(unlocked) == 0 {
		if len(locked) > 0 || hadPrompt {
			return nil, hadPrompt, ErrUnavailable
		}
		return nil, false, ErrNotFound
	}
	// Partition so canonical Go v2 items ("application" == "agent-bridge") sort ahead of legacy Python items.
	var preferred, legacy []dbus.ObjectPath
	for _, p := range unlocked {
		var attrs map[string]string
		pctx, pcancel := context.WithTimeout(context.Background(), ssCallTimeout)
		v, perr := conn.Object(ssBusName, p).GetProperty(ssItemIf + ".Attributes")
		_ = pctx
		pcancel()
		if perr == nil {
			_ = v.Store(&attrs)
		}
		if attrs["application"] == "agent-bridge" {
			preferred = append(preferred, p)
		} else {
			legacy = append(legacy, p)
		}
	}
	return append(preferred, legacy...), hadPrompt, nil
}

func (l *linuxSecretService) deleteItem(conn *dbus.Conn, itemPath dbus.ObjectPath) error {
	ctx, cancel := context.WithTimeout(context.Background(), ssCallTimeout)
	defer cancel()
	var prompt dbus.ObjectPath
	if err := conn.Object(ssBusName, itemPath).CallWithContext(ctx, ssItemIf+".Delete", 0).Store(&prompt); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if prompt != "" && prompt != "/" {
		dismissPrompt(conn, prompt)
		return fmt.Errorf("%w: deletion requires interactive prompt", ErrUnavailable)
	}
	return nil
}

func (l *linuxSecretService) Get(service, name string) (string, error) {
	conn, session, err := l.open()
	if err != nil {
		return "", err
	}
	defer closeSession(conn, session)
	items, _, err := l.searchAll(conn, service, name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssCallTimeout)
	defer cancel()
	var sec dbusSecret
	if err := conn.Object(ssBusName, items[0]).CallWithContext(ctx, ssItemIf+".GetSecret", 0, session).Store(&sec); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return string(sec.Value), nil
}

func (l *linuxSecretService) Set(service, name, value string) error {
	conn, session, err := l.open()
	if err != nil {
		return err
	}
	defer closeSession(conn, session)

	// Best-effort non-interactive unlock of default collection before CreateItem.
	uctx, ucancel := context.WithTimeout(context.Background(), ssCallTimeout)
	var unlockedColl []dbus.ObjectPath
	var uPrompt dbus.ObjectPath
	_ = conn.Object(ssBusName, ssServicePath).CallWithContext(uctx, ssServiceIf+".Unlock", 0, []dbus.ObjectPath{ssDefaultColl}).Store(&unlockedColl, &uPrompt)
	ucancel()
	if uPrompt != "" && uPrompt != "/" {
		dismissPrompt(conn, uPrompt)
		return fmt.Errorf("%w: keyring collection is locked", ErrUnavailable)
	}

	props := map[string]dbus.Variant{
		ssItemIf + ".Label":      dbus.MakeVariant(fmt.Sprintf("%s: %s", service, name)),
		ssItemIf + ".Attributes": dbus.MakeVariant(attrsFor(service, name)),
	}
	sec := dbusSecret{
		Session:     session,
		Parameters:  []byte{},
		Value:       []byte(value),
		ContentType: "text/plain; charset=utf8",
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssCallTimeout)
	defer cancel()
	var item, prompt dbus.ObjectPath
	err = conn.Object(ssBusName, ssDefaultColl).CallWithContext(ctx, ssCollIf+".CreateItem", 0, props, sec, true).Store(&item, &prompt)
	if prompt != "" && prompt != "/" {
		dismissPrompt(conn, prompt)
		return fmt.Errorf("%w: create item requires interactive prompt", ErrUnavailable)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if item == "/" || item == "" {
		return ErrUnavailable
	}
	// Remove any shadowed legacy v1 duplicates (e.g. "application": "Python keyring library")
	// so future Get() calls never return a stale rotated credential.
	if items, _, serr := l.searchAll(conn, service, name); serr == nil {
		for _, p := range items {
			if p != item {
				_ = l.deleteItem(conn, p)
			}
		}
	}
	return nil
}

func (l *linuxSecretService) Delete(service, name string) error {
	conn, session, err := l.open()
	if err != nil {
		return err
	}
	defer closeSession(conn, session)
	items, hadPrompt, err := l.searchAll(conn, service, name)
	if err != nil {
		if err == ErrNotFound {
			return nil
		}
		return err
	}
	var firstErr error
	for _, itemPath := range items {
		if derr := l.deleteItem(conn, itemPath); derr != nil && firstErr == nil {
			firstErr = derr
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if hadPrompt {
		return fmt.Errorf("%w: some locked items required interactive prompt", ErrUnavailable)
	}
	return nil
}
