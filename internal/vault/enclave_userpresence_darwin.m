//go:build darwin && cgo

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#if __has_feature(objc_arc)
#define RC_RELEASE_OBJC(x) do { (void)(x); } while (0)
#define RC_OBJC_VOID(x) ((__bridge const void *)(x))
#else
#define RC_RELEASE_OBJC(x) [(x) release]
#define RC_OBJC_VOID(x) ((const void *)(x))
#endif

static void rc_m_copy_error(CFErrorRef error, const char *prefix, char *buf, size_t bufLen) {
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

// rc_enclave_ecdh_user_presence reloads the non-persistent Secure Enclave key
// from its hardware token and performs ECDH. An LAContext is attached via
// kSecUseAuthenticationContext, so the key's UserPresence access control is
// enforced by the system: Touch ID or the macOS login password is requested for
// each unlock. If allow_interaction is 0 the operation fails immediately when
// user interaction would be required (used by tests to prove enforcement).
int rc_enclave_ecdh_user_presence(const uint8_t *token, size_t tokenLen,
                                  const uint8_t *peerPub, size_t peerLen,
                                  const char *reason, int allow_interaction,
                                  uint8_t **secretOut, size_t *secretLen,
                                  char *errOut, size_t errLen) {
    @autoreleasepool {
        if (!token || tokenLen == 0 || !peerPub || peerLen != 65 || !secretOut || !secretLen) {
            if (errOut && errLen) snprintf(errOut, errLen, "invalid Secure Enclave parameters");
            return 1;
        }
        *secretOut = NULL;
        *secretLen = 0;
        if (errOut && errLen) errOut[0] = 0;

        LAContext *context = [[LAContext alloc] init];
        context.localizedReason = [NSString stringWithUTF8String:(reason && reason[0]) ? reason : "Unlock RelayCat Vault"];
        context.interactionNotAllowed = allow_interaction ? NO : YES;
        // Require a fresh evaluation for every unlock; do not reuse a recent Touch ID success.
        context.touchIDAuthenticationAllowableReuseDuration = 0;

        CFErrorRef error = NULL;
        CFDataRef tokenData = CFDataCreate(kCFAllocatorDefault, token, (CFIndex)tokenLen);
        CFDataRef emptyData = CFDataCreate(kCFAllocatorDefault, NULL, 0);
        const void *keyKeys[] = { kSecAttrKeyType, kSecAttrKeyClass, kSecAttrTokenID, CFSTR("toid"), kSecUseAuthenticationContext };
        const void *keyVals[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate, kSecAttrTokenIDSecureEnclave, tokenData, RC_OBJC_VOID(context) };
        CFDictionaryRef keyAttrs = CFDictionaryCreate(kCFAllocatorDefault, keyKeys, keyVals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        SecKeyRef privKey = SecKeyCreateWithData(emptyData, keyAttrs, &error);
        CFRelease(keyAttrs);
        CFRelease(emptyData);
        CFRelease(tokenData);
        if (!privKey) {
            rc_m_copy_error(error, "Secure Enclave 用户验证或密钥恢复失败", errOut, errLen);
            if (error) CFRelease(error);
            RC_RELEASE_OBJC(context);
            return 1;
        }

        CFDataRef peerData = CFDataCreate(kCFAllocatorDefault, peerPub, (CFIndex)peerLen);
        CFMutableDictionaryRef peerAttrs = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(peerAttrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
        CFDictionarySetValue(peerAttrs, kSecAttrKeyClass, kSecAttrKeyClassPublic);
        SecKeyRef peerKey = SecKeyCreateWithData(peerData, peerAttrs, &error);
        CFRelease(peerData);
        CFRelease(peerAttrs);
        if (!peerKey) {
            rc_m_copy_error(error, "SecKeyCreateWithData(peer)", errOut, errLen);
            if (error) CFRelease(error);
            CFRelease(privKey);
            RC_RELEASE_OBJC(context);
            return 1;
        }

        CFDictionaryRef params = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDataRef secret = SecKeyCopyKeyExchangeResult(privKey, kSecKeyAlgorithmECDHKeyExchangeStandard, peerKey, params, &error);
        CFRelease(params);
        CFRelease(peerKey);
        CFRelease(privKey);
        if (!secret) {
            rc_m_copy_error(error, "Secure Enclave 用户验证或 ECDH 失败", errOut, errLen);
            if (error) CFRelease(error);
            RC_RELEASE_OBJC(context);
            return 1;
        }
        CFIndex n = CFDataGetLength(secret);
        uint8_t *buf = (uint8_t *)malloc((size_t)n);
        if (!buf || n <= 0) {
            if (buf) free(buf);
            CFRelease(secret);
            RC_RELEASE_OBJC(context);
            if (errOut && errLen) snprintf(errOut, errLen, "out of memory");
            return 1;
        }
        memcpy(buf, CFDataGetBytePtr(secret), (size_t)n);
        CFRelease(secret);
        *secretOut = buf;
        *secretLen = (size_t)n;
        RC_RELEASE_OBJC(context);
        return 0;
    }
}
