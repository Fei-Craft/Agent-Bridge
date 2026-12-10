//go:build darwin && cgo

package secrets

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static void ab_zero_free(void *ptr, size_t len) {
    if (!ptr) return;
    if (len > 0) {
        memset_s(ptr, len, 0, len);
    }
    free(ptr);
}

static OSStatus ab_kc_get(const char *service, const char *account, void **out_data, UInt32 *out_len) {
    CFStringRef svc = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
    if (!svc || !acc) {
        if (svc) CFRelease(svc);
        if (acc) CFRelease(acc);
        return errSecAllocate;
    }
    const void *keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit };
    const void *vals[] = { kSecClassGenericPassword, svc, acc, kCFBooleanTrue, kSecMatchLimitOne };
    CFDictionaryRef query = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) {
        CFRelease(svc);
        CFRelease(acc);
        return errSecAllocate;
    }
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(svc);
    CFRelease(acc);
    if (status == errSecSuccess && result != NULL) {
        CFDataRef data = (CFDataRef)result;
        CFIndex len = CFDataGetLength(data);
        if (len < 0 || len > INT_MAX) {
            CFRelease(result);
            return errSecParam;
        }
        void *buf = malloc((size_t)(len > 0 ? len : 1));
        if (!buf) {
            CFRelease(result);
            return errSecAllocate;
        }
        if (len > 0) {
            CFDataGetBytes(data, CFRangeMake(0, len), (UInt8 *)buf);
        }
        *out_data = buf;
        *out_len = (UInt32)len;
        CFRelease(result);
    }
    return status;
}

static OSStatus ab_kc_set(const char *service, const char *account, const void *data, UInt32 len) {
    CFStringRef svc = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
    CFDataRef val = CFDataCreate(NULL, (const UInt8 *)data, (CFIndex)len);
    if (!svc || !acc || !val) {
        if (svc) CFRelease(svc);
        if (acc) CFRelease(acc);
        if (val) CFRelease(val);
        return errSecAllocate;
    }
    const void *qkeys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void *qvals[] = { kSecClassGenericPassword, svc, acc };
    CFDictionaryRef query = CFDictionaryCreate(NULL, qkeys, qvals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    const void *ukeys[] = { kSecValueData };
    const void *uvals[] = { val };
    CFDictionaryRef update = CFDictionaryCreate(NULL, ukeys, uvals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query || !update) {
        if (update) CFRelease(update);
        if (query) CFRelease(query);
        CFRelease(val);
        CFRelease(svc);
        CFRelease(acc);
        return errSecAllocate;
    }

    OSStatus status = SecItemUpdate(query, update);
    if (status == errSecItemNotFound) {
        const void *akeys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData, kSecAttrAccessible };
        const void *avals[] = { kSecClassGenericPassword, svc, acc, val, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
        CFDictionaryRef add = CFDictionaryCreate(NULL, akeys, avals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        if (!add) {
            status = errSecAllocate;
        } else {
            status = SecItemAdd(add, NULL);
            CFRelease(add);
            // Retry update once if a concurrent writer created the item between Update and Add.
            if (status == errSecDuplicateItem) {
                status = SecItemUpdate(query, update);
            }
        }
    }
    CFRelease(update);
    CFRelease(query);
    CFRelease(val);
    CFRelease(svc);
    CFRelease(acc);
    return status;
}

static OSStatus ab_kc_delete(const char *service, const char *account) {
    CFStringRef svc = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
    if (!svc || !acc) {
        if (svc) CFRelease(svc);
        if (acc) CFRelease(acc);
        return errSecAllocate;
    }
    const void *keys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void *vals[] = { kSecClassGenericPassword, svc, acc };
    CFDictionaryRef query = CFDictionaryCreate(NULL, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) {
        CFRelease(svc);
        CFRelease(acc);
        return errSecAllocate;
    }
    OSStatus status = errSecSuccess;
    // Loop until errSecItemNotFound so legacy duplicate keychain items are all removed.
    for (int i = 0; i < 64; i++) {
        OSStatus st = SecItemDelete(query);
        if (st == errSecItemNotFound) {
            break;
        }
        if (st != errSecSuccess) {
            status = st;
            break;
        }
    }
    CFRelease(query);
    CFRelease(svc);
    CFRelease(acc);
    return status;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unsafe"
)

type darwinKeychain struct{}

func defaultBackend() Backend {
	return &darwinKeychain{}
}

func validateKeychainNames(service, name string) error {
	if strings.ContainsRune(service, 0) || strings.ContainsRune(name, 0) {
		return errors.New("keychain service/account must not contain NUL bytes")
	}
	return nil
}

func (d *darwinKeychain) Get(service, name string) (string, error) {
	if err := validateKeychainNames(service, name); err != nil {
		return "", err
	}
	cs := C.CString(service)
	ca := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var outData unsafe.Pointer
	var outLen C.UInt32
	status := C.ab_kc_get(cs, ca, &outData, &outLen)
	if status == C.errSecItemNotFound {
		return "", ErrNotFound
	}
	if status != C.errSecSuccess {
		return "", fmt.Errorf("keychain get failed: OSStatus %d", int(status))
	}
	defer C.ab_zero_free(outData, C.size_t(outLen))
	return string(C.GoBytes(outData, C.int(outLen))), nil
}

func (d *darwinKeychain) Set(service, name, value string) error {
	if err := validateKeychainNames(service, name); err != nil {
		return err
	}
	raw := []byte(value)
	if len(raw) > math.MaxInt32 {
		return errors.New("secret value too large for keychain")
	}
	cs := C.CString(service)
	ca := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var ptr unsafe.Pointer
	if len(raw) > 0 {
		ptr = C.CBytes(raw)
		defer C.ab_zero_free(ptr, C.size_t(len(raw)))
	}
	status := C.ab_kc_set(cs, ca, ptr, C.UInt32(len(raw)))
	if status != C.errSecSuccess {
		return fmt.Errorf("keychain set failed: OSStatus %d", int(status))
	}
	return nil
}

func (d *darwinKeychain) Delete(service, name string) error {
	if err := validateKeychainNames(service, name); err != nil {
		return err
	}
	cs := C.CString(service)
	ca := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	status := C.ab_kc_delete(cs, ca)
	if status == C.errSecItemNotFound || status == C.errSecSuccess {
		return nil
	}
	return fmt.Errorf("keychain delete failed: OSStatus %d", int(status))
}
