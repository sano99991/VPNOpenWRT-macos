#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>

namespace vpn {

// Thin wrapper around Windows DPAPI (CryptProtectData) scoped to the current
// user. The service never persists secrets; the UI stores the protected blob
// in its local data directory.
class SecretStore {
public:
    static bool available();

    static QByteArray protect(const QByteArray& plain, QString* error = nullptr);
    static QByteArray unprotect(const QByteArray& blob, QString* error = nullptr);

    static QByteArray protectJson(const QJsonObject& object, QString* error = nullptr);
    static QJsonObject unprotectJson(const QByteArray& blob, QString* error = nullptr);

    static QByteArray entropy();

    // Removes the platform-backed secret material (Keychain item on macOS).
    static bool clear(QString* error = nullptr);
};

} // namespace vpn
