#include "secretstore.h"
#include "androidbridge.h"

#include <QJsonDocument>

namespace vpn {
namespace {
const QByteArray kHeader("VPNOpenWRT/keystore/1");
} // namespace

QByteArray SecretStore::entropy()
{
    return kHeader;
}

bool SecretStore::clear(QString* error)
{
    // Android Keystore entries are keyed by the generated blob; removing
    // secrets.bin drops the only reference to them.
    Q_UNUSED(error);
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
    const QByteArray blob = androidbridge::encryptSecret(plain, error);
    if (blob.isEmpty())
        return {};
    return kHeader + blob;
}

QByteArray SecretStore::unprotect(const QByteArray& blob, QString* error)
{
    if (!blob.startsWith(kHeader)) {
        if (error)
            *error = QStringLiteral("unexpected secret blob format");
        return {};
    }
    return androidbridge::decryptSecret(blob.mid(kHeader.size()), error);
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
