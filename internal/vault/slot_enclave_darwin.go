//go:build darwin && cgo

package vault

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation -framework LocalAuthentication -framework Foundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Implemented in enclave_userpresence_darwin.m. Uses LocalAuthentication's
// LAContext so Secure Enclave private-key operations require fresh user
// presence (Touch ID or the macOS login password).
extern int rc_enclave_ecdh_user_presence(const uint8_t *token, size_t tokenLen,
                                         const uint8_t *peerPub, size_t peerLen,
                                         const char *reason, int allow_interaction,
                                         uint8_t **secretOut, size_t *secretLen,
                                         char *errOut, size_t errLen);

static void rc_copy_cferror(CFErrorRef error, const char *prefix, char *buf, size_t bufLen) {
    if (!buf || bufLen == 0) return;
    buf[0] = 0;
    char detail[384];
    detail[0] = 0;
    if (error) {
        CFStringRef desc = CFErrorCopyDescription(error);
        if (desc) {
            CFStringGetCString(desc, detail, (CFIndex)sizeof(detail), kCFStringEncodingUTF8);
            CFRelease(desc);
        }
        if (detail[0] == 0) snprintf(detail, sizeof(detail), "CFError %ld", (long)CFErrorGetCode(error));
    } else {
        snprintf(detail, sizeof(detail), "unknown error");
    }
    snprintf(buf, bufLen, "%s: %s", prefix, detail);
}

// rc_enclave_make_key creates a non-persistent P-256 key inside the Secure
// Enclave. No keychain entitlement is required. Only the public key and the
// hardware-bound key token ("toid") are returned; the private scalar never
// leaves the Secure Enclave and the token cannot be used to export it.
// When require_presence is non-zero, the access control requires fresh user
// presence (Touch ID or macOS login password) for every private-key use.
static int rc_enclave_make_key(int require_presence, uint8_t **pubOut, size_t *pubLen,
                               uint8_t **tokenOut, size_t *tokenLen,
                               char *errOut, size_t errLen) {
    CFErrorRef error = NULL;
    SecAccessControlCreateFlags flags = kSecAccessControlPrivateKeyUsage;
    if (require_presence) {
        flags |= kSecAccessControlUserPresence;
    }
    SecAccessControlRef access = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error);
    if (!access) {
        rc_copy_cferror(error, "SecAccessControlCreateWithFlags", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    CFMutableDictionaryRef priv = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(priv, kSecAttrIsPermanent, kCFBooleanFalse);
    CFDictionarySetValue(priv, kSecAttrAccessControl, access);

    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(attrs, kSecAttrKeySizeInBits, bitsNum);
    CFDictionarySetValue(attrs, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
    CFDictionarySetValue(attrs, kSecPrivateKeyAttrs, priv);

    SecKeyRef privKey = SecKeyCreateRandomKey(attrs, &error);
    CFRelease(attrs); CFRelease(priv); CFRelease(bitsNum); CFRelease(access);
    if (!privKey) {
        rc_copy_cferror(error, "SecKeyCreateRandomKey", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    CFDictionaryRef keyAttrs = SecKeyCopyAttributes(privKey);
    CFTypeRef token = NULL;
    if (keyAttrs) {
        token = CFDictionaryGetValue(keyAttrs, CFSTR("toid"));
        if (token) CFRetain(token);
        CFRelease(keyAttrs);
    }
    SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
    CFRelease(privKey);
    if (!pubKey) {
        if (token) CFRelease(token);
        snprintf(errOut, errLen, "SecKeyCopyPublicKey failed");
        return 1;
    }
    CFDataRef pubData = SecKeyCopyExternalRepresentation(pubKey, &error);
    CFRelease(pubKey);
    if (!pubData) {
        if (token) CFRelease(token);
        rc_copy_cferror(error, "SecKeyCopyExternalRepresentation", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    if (!token || CFGetTypeID(token) != CFDataGetTypeID() || CFDataGetLength((CFDataRef)token) == 0) {
        CFRelease(pubData);
        if (token) CFRelease(token);
        snprintf(errOut, errLen, "Secure Enclave key did not expose a hardware key token");
        return 1;
    }
    CFIndex pubN = CFDataGetLength(pubData);
    CFIndex tokN = CFDataGetLength((CFDataRef)token);
    uint8_t *pubBuf = (uint8_t *)malloc((size_t)pubN);
    uint8_t *tokBuf = (uint8_t *)malloc((size_t)tokN);
    if (!pubBuf || !tokBuf) {
        if (pubBuf) free(pubBuf);
        if (tokBuf) free(tokBuf);
        CFRelease(pubData); CFRelease(token);
        snprintf(errOut, errLen, "out of memory");
        return 1;
    }
    memcpy(pubBuf, CFDataGetBytePtr(pubData), (size_t)pubN);
    memcpy(tokBuf, CFDataGetBytePtr((CFDataRef)token), (size_t)tokN);
    CFRelease(pubData); CFRelease(token);
    *pubOut = pubBuf; *pubLen = (size_t)pubN;
    *tokenOut = tokBuf; *tokenLen = (size_t)tokN;
    return 0;
}

static int rc_probe_enclave(char *errOut, size_t errLen) {
    uint8_t *pub = NULL; size_t pubLen = 0;
    uint8_t *tok = NULL; size_t tokLen = 0;
    // Probe creates a throwaway key without UserPresence so capability detection
    // never triggers an authentication prompt.
    int rc = rc_enclave_make_key(0, &pub, &pubLen, &tok, &tokLen, errOut, errLen);
    if (pub) free(pub);
    if (tok) free(tok);
    return rc;
}
*/
import "C"

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"unsafe"

	"relaycat/internal/crypto"
)

// secureEnclaveProvider implements a real Secure Enclave key slot on macOS.
//
// A non-exportable P-256 key is generated inside the Secure Enclave. RelayCat
// stores only the public key and the Secure Enclave's hardware-bound key token
// ("toid"): the private scalar never exists in process memory and cannot be
// exported. Wrapping performs ECDH between an ephemeral software P-256 key and
// the enclave public key, derives a KEK with HKDF-SHA256 and wraps the master
// key with XChaCha20-Poly1305. Unwrapping reloads the enclave key from its
// token and performs ECDH with SecKeyCopyKeyExchangeResult, so key agreement
// runs inside the Secure Enclave.
//
// Using a non-persistent key means no keychain entitlement or provisioning
// profile is required; the token is bound to this Mac's Secure Enclave.
type secureEnclaveProvider struct{}

func newSecureEnclaveProvider() SlotProvider { return &secureEnclaveProvider{} }

func (p *secureEnclaveProvider) Kind() string { return SlotSecureEnclave }

type enclaveSlotParams struct {
	Version         int    `json:"version"`
	UserPresence    bool   `json:"user_presence"`
	KeyTokenB64     string `json:"key_token_b64"`
	EphemeralPubB64 string `json:"ephemeral_pub_b64"`
	EnclavePubB64   string `json:"enclave_pub_b64"`
}

func (p *secureEnclaveProvider) probe() (bool, string) {
	var errBuf [512]C.char
	if rc := C.rc_probe_enclave(&errBuf[0], C.size_t(len(errBuf))); rc != 0 {
		msg := C.GoString(&errBuf[0])
		if msg == "" {
			msg = "Secure Enclave 不可用"
		}
		return false, msg
	}
	return true, ""
}

func (p *secureEnclaveProvider) Capability(context.Context) Capability {
	cap := Capability{Kind: SlotSecureEnclave, Name: "Secure Enclave"}
	if ok, reason := p.probe(); !ok {
		cap.Reason = "此 Mac 的 Secure Enclave 不可用：" + reason
		return cap
	}
	cap.Available = true
	cap.Detail = "使用 Secure Enclave 内不可导出的 P-256 密钥（ECDH + HKDF-SHA256）包装主密钥；每次解锁都需要 Touch ID 或系统登录密码确认（UserPresence），仅绑定本机。"
	return cap
}

func (p *secureEnclaveProvider) Wrap(ctx context.Context, req WrapRequest) (WrapResult, error) {
	if len(req.MasterKey) != crypto.KeySize {
		return WrapResult{}, crypto.ErrInvalidKey
	}
	var pubOut *C.uint8_t
	var pubLen C.size_t
	var tokOut *C.uint8_t
	var tokLen C.size_t
	var errBuf [512]C.char
	if rc := C.rc_enclave_make_key(1, &pubOut, &pubLen, &tokOut, &tokLen, &errBuf[0], C.size_t(len(errBuf))); rc != 0 {
		return WrapResult{}, fmt.Errorf("%w: 创建 Secure Enclave 密钥失败：%s", ErrHardwareUnavailable, C.GoString(&errBuf[0]))
	}
	enclavePub := C.GoBytes(unsafe.Pointer(pubOut), C.int(pubLen))
	C.free(unsafe.Pointer(pubOut))
	keyToken := C.GoBytes(unsafe.Pointer(tokOut), C.int(tokLen))
	C.free(unsafe.Pointer(tokOut))

	enclaveKey, err := ecdh.P256().NewPublicKey(enclavePub)
	if err != nil {
		return WrapResult{}, fmt.Errorf("invalid enclave public key: %w", err)
	}
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return WrapResult{}, err
	}
	shared, err := ephemeral.ECDH(enclaveKey)
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(shared)
	kek, err := crypto.DeriveSubkey(shared, []byte("relaycat-enclave-slot:"+req.SlotID), "relaycat:vault:secure-enclave:v1")
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Encrypt(kek, req.MasterKey, slotAAD(req.SlotID))
	if err != nil {
		return WrapResult{}, err
	}
	params, err := mustJSON(enclaveSlotParams{
		Version:         1,
		UserPresence:    true,
		KeyTokenB64:     base64.StdEncoding.EncodeToString(keyToken),
		EphemeralPubB64: base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		EnclavePubB64:   base64.StdEncoding.EncodeToString(enclavePub),
	})
	if err != nil {
		return WrapResult{}, err
	}
	return WrapResult{
		Params:           params,
		WrappedMasterKey: wrapped,
		Notice:           "Secure Enclave 槽位已注册（UserPresence）。每次解锁都需要通过 Touch ID 或系统登录密码确认；硬件密钥受本机 Secure Enclave 保护，无法导出或迁移。",
	}, nil
}

// Unwrap requires fresh user presence (Touch ID or macOS login password) via
// LocalAuthentication before the Secure Enclave performs the private-key ECDH.
func (p *secureEnclaveProvider) Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error) {
	return p.unwrapWithInteraction(req, true)
}

// unwrapWithInteraction is Unwrap with an explicit interaction switch. Setting
// allowInteraction to false is used by tests to prove that the hardware access
// control actually enforces UserPresence (the operation must fail immediately
// with an interaction-not-allowed error instead of succeeding silently).
func (p *secureEnclaveProvider) unwrapWithInteraction(req UnwrapRequest, allowInteraction bool) ([]byte, error) {
	var params enclaveSlotParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Version != 1 {
		return nil, ErrCorruptSlot
	}
	if !params.UserPresence {
		return nil, fmt.Errorf("%w: 旧版 Secure Enclave 槽位未启用 UserPresence，请撤销后重新注册", ErrHardwareUnavailable)
	}
	keyToken, err := base64.StdEncoding.DecodeString(params.KeyTokenB64)
	if err != nil || len(keyToken) == 0 || len(keyToken) > 8192 {
		return nil, ErrCorruptSlot
	}
	ephemeralPub, err := base64.StdEncoding.DecodeString(params.EphemeralPubB64)
	if err != nil || len(ephemeralPub) != 65 {
		return nil, ErrCorruptSlot
	}
	reason := C.CString("解锁 RelayCat Vault（Secure Enclave）")
	defer C.free(unsafe.Pointer(reason))
	allow := C.int(0)
	if allowInteraction {
		allow = 1
	}
	var secretOut *C.uint8_t
	var secretLen C.size_t
	var errBuf [512]C.char
	if rc := C.rc_enclave_ecdh_user_presence(
		(*C.uint8_t)(unsafe.Pointer(&keyToken[0])), C.size_t(len(keyToken)),
		(*C.uint8_t)(unsafe.Pointer(&ephemeralPub[0])), C.size_t(len(ephemeralPub)),
		reason, allow, &secretOut, &secretLen, &errBuf[0], C.size_t(len(errBuf))); rc != 0 {
		return nil, fmt.Errorf("%w: Secure Enclave 用户验证失败或已取消：%s", ErrHardwareUnavailable, C.GoString(&errBuf[0]))
	}
	shared := C.GoBytes(unsafe.Pointer(secretOut), C.int(secretLen))
	C.free(unsafe.Pointer(secretOut))
	defer crypto.Zero(shared)
	kek, err := crypto.DeriveSubkey(shared, []byte("relaycat-enclave-slot:"+req.SlotID), "relaycat:vault:secure-enclave:v1")
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kek)
	mk, err := crypto.Decrypt(kek, req.WrappedMasterKey, slotAAD(req.SlotID))
	if err != nil {
		return nil, ErrInvalidCredential
	}
	return mk, nil
}

// Delete is a no-op: the enclave key is non-persistent and its token lives
// only in the key_slots row, which is deleted with the slot.
func (p *secureEnclaveProvider) Delete(context.Context, json.RawMessage) error { return nil }
