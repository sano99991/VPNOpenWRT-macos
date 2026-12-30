#include "secretstore.h"

#include <QByteArray>
#include <QJsonDocument>

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

namespace vpn {
namespace {

const QByteArray kHeader("VPNOpenWRT/keychain/1");
const CFStringRef kService = CFSTR("VPNOpenWRT secrets");
const CFStringRef kAccount = CFSTR("vpnopenwrt-secrets");

QString securityError(OSStatus status)
{
    CFStringRef text = SecCopyErrorMessageString(status, nullptr);
    if (!text)
        return QStringLiteral("Keychain error %1").arg(status);
    const CFIndex length = CFStringGetLength(text);
    const CFIndex maxSize = CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8) + 1;
    QByteArray buffer(static_cast<qsizetype>(maxSize), '\0');
    const bool ok = CFStringGetCString(text, buffer.data(), buffer.size(), kCFStringEncodingUTF8);
    CFRelease(text);
    if (!ok)
        return QStringLiteral("Keychain error %1").arg(status);
    return QString::fromUtf8(buffer.constData()).trimmed();
}

QByteArray cfDataToQByteArray(CFDataRef data)
{
    if (!data)
        return {};
    return QByteArray(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
                      static_cast<qsizetype>(CFDataGetLength(data)));
}

CFDataRef qByteArrayToCfData(const QByteArray& bytes)
{
    return CFDataCreate(kCFAllocatorDefault,
                        reinterpret_cast<const UInt8*>(bytes.constData()),
                        static_cast<CFIndex>(bytes.size()));
}

bool storeInKeychain(const QByteArray& plain, QString* error)
{
    CFDataRef data = qByteArrayToCfData(plain);
    if (!data) {
        if (error)
            *error = QStringLiteral("cannot allocate Keychain data");
        return false;
    }

    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, kService);
    CFDictionarySetValue(query, kSecAttrAccount, kAccount);
    // Delete first so the item always belongs to the current login Keychain.
    const OSStatus deleteStatus = SecItemDelete(query);
    if (deleteStatus != errSecSuccess && deleteStatus != errSecItemNotFound) {
        CFRelease(data);
        CFRelease(query);
        if (error)
            *error = securityError(deleteStatus);
        return false;
    }

    CFMutableDictionaryRef attributes = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attributes, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(attributes, kSecAttrService, kService);
    CFDictionarySetValue(attributes, kSecAttrAccount, kAccount);
    CFDictionarySetValue(attributes, kSecAttrLabel, CFSTR("VPNOpenWRT"));
    CFDictionarySetValue(attributes, kSecAttrAccessible,
                         kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
    CFDictionarySetValue(attributes, kSecValueData, data);

    const OSStatus status = SecItemAdd(attributes, nullptr);
    CFRelease(attributes);
    CFRelease(data);
    CFRelease(query);
    if (status != errSecSuccess) {
        if (error)
            *error = securityError(status);
        return false;
    }
    return true;
}

bool loadFromKeychain(QByteArray* plain, QString* error)
{
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, kService);
    CFDictionarySetValue(query, kSecAttrAccount, kAccount);
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef item = nullptr;
    const OSStatus status = SecItemCopyMatching(query, &item);
    CFRelease(query);
    if (status != errSecSuccess) {
        if (error)
            *error = securityError(status);
        return false;
    }
    const QByteArray result = cfDataToQByteArray(static_cast<CFDataRef>(item));
    if (item)
        CFRelease(item);
    if (result.isEmpty()) {
        if (error)
            *error = QStringLiteral("empty Keychain secret");
        return false;
    }
    *plain = result;
    return true;
}

} // namespace

QByteArray SecretStore::entropy()
{
    return kHeader;
}

bool SecretStore::clear(QString* error)
{
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, kService);
    CFDictionarySetValue(query, kSecAttrAccount, kAccount);
    const OSStatus status = SecItemDelete(query);
    CFRelease(query);
    if (status != errSecSuccess && status != errSecItemNotFound) {
        if (error)
            *error = securityError(status);
        return false;
    }
    return true;
}

bool SecretStore::available()
{
    return true;
}

QByteArray SecretStore::protect(const QByteArray& plain, QString* error)
{
    if (plain.isEmpty()) {
        if (error)
            *error = QStringLiteral("nothing to protect");
        return {};
    }
    if (!storeInKeychain(plain, error))
        return {};
    // secrets.bin holds only a reference marker plus random padding; the actual
    // secrets never leave the user's macOS Keychain.
    UInt8 nonce[16] = {};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(nonce), nonce) != errSecSuccess)
        return {};
    return kHeader + QByteArray(reinterpret_cast<const char*>(nonce), sizeof(nonce));
}

QByteArray SecretStore::unprotect(const QByteArray& blob, QString* error)
{
    if (!blob.startsWith(kHeader)) {
        if (error)
            *error = QStringLiteral("unexpected secret blob format");
        return {};
    }
    QByteArray plain;
    if (!loadFromKeychain(&plain, error))
        return {};
    return plain;
}

QByteArray SecretStore::protectJson(const QJsonObject& object, QString* error)
{
    return protect(QJsonDocument(object).toJson(QJsonDocument::Compact), error);
}

QJsonObject SecretStore::unprotectJson(const QByteArray& blob, QString* error)
{
    const QByteArray plain = unprotect(blob, error);
    if (plain.isEmpty())
        return {};
    QJsonParseError parseError {};
    const QJsonDocument document = QJsonDocument::fromJson(plain, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error)
            *error = QStringLiteral("decrypted secrets are not a JSON object: %1")
                         .arg(parseError.errorString());
        return {};
    }
    return document.object();
}

} // namespace vpn
