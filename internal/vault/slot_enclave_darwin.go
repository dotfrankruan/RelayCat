//go:build darwin && cgo

package vault

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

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
static int rc_enclave_make_key(uint8_t **pubOut, size_t *pubLen,
                               uint8_t **tokenOut, size_t *tokenLen,
                               char *errOut, size_t errLen) {
    CFErrorRef error = NULL;
    SecAccessControlRef access = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlPrivateKeyUsage, &error);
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
    int rc = rc_enclave_make_key(&pub, &pubLen, &tok, &tokLen, errOut, errLen);
    if (pub) free(pub);
    if (tok) free(tok);
    return rc;
}

static int rc_enclave_reload_key(const uint8_t *token, size_t tokenLen, SecKeyRef *keyOut, char *errOut, size_t errLen) {
    CFErrorRef error = NULL;
    CFDataRef tokenData = CFDataCreate(kCFAllocatorDefault, token, (CFIndex)tokenLen);
    CFDataRef emptyData = CFDataCreate(kCFAllocatorDefault, NULL, 0);
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeyClass, kSecAttrTokenID, CFSTR("toid") };
    const void *vals[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate, kSecAttrTokenIDSecureEnclave, tokenData };
    CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecKeyRef key = SecKeyCreateWithData(emptyData, attrs, &error);
    CFRelease(attrs);
    CFRelease(emptyData);
    CFRelease(tokenData);
    if (!key) {
        rc_copy_cferror(error, "SecKeyCreateWithData", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    *keyOut = key;
    return 0;
}

static int rc_enclave_public_from_key(SecKeyRef privKey, uint8_t **pubOut, size_t *pubLen, char *errOut, size_t errLen) {
    CFErrorRef error = NULL;
    SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
    if (!pubKey) { snprintf(errOut, errLen, "SecKeyCopyPublicKey failed"); return 1; }
    CFDataRef pubData = SecKeyCopyExternalRepresentation(pubKey, &error);
    CFRelease(pubKey);
    if (!pubData) {
        rc_copy_cferror(error, "SecKeyCopyExternalRepresentation(pub)", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    CFIndex n = CFDataGetLength(pubData);
    uint8_t *buf = (uint8_t *)malloc((size_t)n);
    if (!buf || n <= 0) { if (buf) free(buf); CFRelease(pubData); snprintf(errOut, errLen, "out of memory"); return 1; }
    memcpy(buf, CFDataGetBytePtr(pubData), (size_t)n);
    CFRelease(pubData);
    *pubOut = buf; *pubLen = (size_t)n;
    return 0;
}

static int rc_enclave_ecdh(SecKeyRef privKey, const uint8_t *peerPub, size_t peerLen,
                           uint8_t **secretOut, size_t *secretLen, char *errOut, size_t errLen) {
    CFErrorRef error = NULL;
    CFDataRef peerData = CFDataCreate(kCFAllocatorDefault, peerPub, (CFIndex)peerLen);
    CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(attrs, kSecAttrKeyClass, kSecAttrKeyClassPublic);
    SecKeyRef peerKey = SecKeyCreateWithData(peerData, attrs, &error);
    CFRelease(peerData); CFRelease(attrs);
    if (!peerKey) {
        rc_copy_cferror(error, "SecKeyCreateWithData(peer)", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    CFDictionaryRef params = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef secret = SecKeyCopyKeyExchangeResult(privKey, kSecKeyAlgorithmECDHKeyExchangeStandard, peerKey, params, &error);
    CFRelease(params);
    CFRelease(peerKey);
    if (!secret) {
        rc_copy_cferror(error, "SecKeyCopyKeyExchangeResult", errOut, errLen);
        if (error) CFRelease(error);
        return 1;
    }
    CFIndex n = CFDataGetLength(secret);
    uint8_t *buf = (uint8_t *)malloc((size_t)n);
    if (!buf || n <= 0) {
        if (buf) free(buf);
        CFRelease(secret);
        snprintf(errOut, errLen, "out of memory");
        return 1;
    }
    memcpy(buf, CFDataGetBytePtr(secret), (size_t)n);
    CFRelease(secret);
    *secretOut = buf;
    *secretLen = (size_t)n;
    return 0;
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
	cap.Detail = "使用 Secure Enclave 内不可导出的 P-256 密钥（ECDH + HKDF-SHA256）包装主密钥；仅存储硬件密钥令牌，不依赖钥匙串授权或 SSH 私钥。"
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
	if rc := C.rc_enclave_make_key(&pubOut, &pubLen, &tokOut, &tokLen, &errBuf[0], C.size_t(len(errBuf))); rc != 0 {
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
		Notice:           "Secure Enclave 槽位已注册。硬件密钥受本机 Secure Enclave 保护，无法导出或迁移到其他设备。",
	}, nil
}

func (p *secureEnclaveProvider) Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error) {
	var params enclaveSlotParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Version != 1 {
		return nil, ErrCorruptSlot
	}
	keyToken, err := base64.StdEncoding.DecodeString(params.KeyTokenB64)
	if err != nil || len(keyToken) == 0 || len(keyToken) > 8192 {
		return nil, ErrCorruptSlot
	}
	ephemeralPub, err := base64.StdEncoding.DecodeString(params.EphemeralPubB64)
	if err != nil || len(ephemeralPub) != 65 {
		return nil, ErrCorruptSlot
	}
	var privKey C.SecKeyRef
	var errBuf [512]C.char
	if rc := C.rc_enclave_reload_key((*C.uint8_t)(unsafe.Pointer(&keyToken[0])), C.size_t(len(keyToken)), &privKey, &errBuf[0], C.size_t(len(errBuf))); rc != 0 {
		return nil, fmt.Errorf("%w: 无法恢复 Secure Enclave 硬件密钥：%s", ErrHardwareUnavailable, C.GoString(&errBuf[0]))
	}
	defer C.CFRelease(C.CFTypeRef(privKey))
	var secretOut *C.uint8_t
	var secretLen C.size_t
	if rc := C.rc_enclave_ecdh(privKey, (*C.uint8_t)(unsafe.Pointer(&ephemeralPub[0])), C.size_t(len(ephemeralPub)), &secretOut, &secretLen, &errBuf[0], C.size_t(len(errBuf))); rc != 0 {
		return nil, fmt.Errorf("%w: Secure Enclave ECDH 失败：%s", ErrHardwareUnavailable, C.GoString(&errBuf[0]))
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
