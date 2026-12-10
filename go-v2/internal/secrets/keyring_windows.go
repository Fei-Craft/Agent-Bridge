//go:build windows

package secrets

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	credMaxBlobBytes        = 2560 // Win32 CRED_MAX_CREDENTIAL_BLOB_SIZE (5*512)
	errElementNotFound      = syscall.Errno(1168) // ERROR_NOT_FOUND
)

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type windowsBackend struct{}

func defaultBackend() Backend {
	return &windowsBackend{}
}

func credTargetV2(service, name string) string {
	return service + ":" + name
}

func credReadRaw(target string) (userName string, blob []byte, err error) {
	if err := procCredReadW.Find(); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if err := procCredFree.Find(); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	tPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return "", nil, err
	}
	var cred *credentialW
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if r1 == 0 {
		if errors.Is(callErr, errElementNotFound) {
			return "", nil, ErrNotFound
		}
		return "", nil, callErr
	}
	if cred == nil {
		return "", nil, ErrNotFound
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.UserName != nil {
		userName = windows.UTF16PtrToString(cred.UserName)
	}
	if cred.CredentialBlobSize > 0 && cred.CredentialBlob != nil {
		src := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)
		blob = make([]byte, len(src))
		copy(blob, src)
	}
	return userName, blob, nil
}

func credWriteRaw(target, userName string, blob []byte) error {
	if err := procCredWriteW.Find(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if len(blob) > credMaxBlobBytes {
		return fmt.Errorf("credential exceeds Windows Credential Manager maximum size (%d bytes)", credMaxBlobBytes)
	}
	tPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	uPtr, err := windows.UTF16PtrFromString(userName)
	if err != nil {
		return err
	}
	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}
	cred := credentialW{
		Type:               credTypeGeneric,
		TargetName:         tPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           uPtr,
	}
	r1, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		return callErr
	}
	return nil
}

func credDeleteRaw(target string) error {
	if err := procCredDeleteW.Find(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	tPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r1, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(credTypeGeneric),
		0,
	)
	if r1 == 0 {
		if errors.Is(callErr, errElementNotFound) {
			return ErrNotFound
		}
		return callErr
	}
	return nil
}

func (w *windowsBackend) readLegacy(service, name string) (val string, legacyTarget string, err error) {
	// Python jaraco/keyring WinVaultKeyring stores either "<username>@<service>"
	// or bare "<service>" with UserName == <username>, encoded as UTF-16LE.
	atTarget := name + "@" + service
	var firstErr error
	if _, blob, rerr := credReadRaw(atTarget); rerr == nil {
		decoded, derr := DecodeWinVaultLegacyBlob(blob)
		if derr != nil {
			return "", "", derr
		}
		return decoded, atTarget, nil
	} else if !errors.Is(rerr, ErrNotFound) {
		firstErr = rerr
	}
	if user, blob, rerr := credReadRaw(service); rerr == nil && user == name {
		decoded, derr := DecodeWinVaultLegacyBlob(blob)
		if derr != nil {
			return "", "", derr
		}
		return decoded, service, nil
	} else if rerr != nil && !errors.Is(rerr, ErrNotFound) && firstErr == nil {
		firstErr = rerr
	}
	if firstErr != nil {
		return "", "", firstErr
	}
	return "", "", ErrNotFound
}

func (w *windowsBackend) Get(service, name string) (string, error) {
	if _, blob, err := credReadRaw(credTargetV2(service, name)); err == nil {
		return string(blob), nil
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	val, _, err := w.readLegacy(service, name)
	return val, err
}

func (w *windowsBackend) Set(service, name, value string) error {
	return credWriteRaw(credTargetV2(service, name), name, []byte(value))
}

func (w *windowsBackend) Delete(service, name string) error {
	var firstErr error
	if err := credDeleteRaw(credTargetV2(service, name)); err != nil && !errors.Is(err, ErrNotFound) {
		firstErr = err
	}
	// Clean any matching legacy WinVaultKeyring target so deletion is authoritative.
	if err := credDeleteRaw(name + "@" + service); err != nil && !errors.Is(err, ErrNotFound) && firstErr == nil {
		firstErr = err
	}
	if user, _, rerr := credReadRaw(service); rerr == nil && user == name {
		if err := credDeleteRaw(service); err != nil && !errors.Is(err, ErrNotFound) && firstErr == nil {
			firstErr = err
		}
	} else if rerr != nil && !errors.Is(rerr, ErrNotFound) && firstErr == nil {
		firstErr = rerr
	}
	return firstErr
}

// MigrateLegacy copies Python WinVaultKeyring UTF-16LE entries into canonical v2 UTF-8 entries.
func (w *windowsBackend) MigrateLegacy(service string, names []string, cleanLegacy bool) ([]string, []string, error) {
	var migrated, skipped []string
	var firstErr error
	for _, name := range names {
		if _, _, err := credReadRaw(credTargetV2(service, name)); err == nil {
			skipped = append(skipped, name)
			continue
		} else if !errors.Is(err, ErrNotFound) {
			if firstErr == nil {
				firstErr = err
			}
			skipped = append(skipped, name)
			continue
		}
		val, legacyTarget, err := w.readLegacy(service, name)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			skipped = append(skipped, name)
			continue
		}
		if err := w.Set(service, name, val); err != nil {
			return migrated, skipped, err
		}
		if cleanLegacy && legacyTarget != "" {
			if derr := credDeleteRaw(legacyTarget); derr != nil && !errors.Is(derr, ErrNotFound) && firstErr == nil {
				firstErr = derr
			}
		}
		migrated = append(migrated, name)
	}
	return migrated, skipped, firstErr
}
