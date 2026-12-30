#include "secretstore.h"

#include <QJsonDocument>

#include <windows.h>
#include <wincrypt.h>

namespace vpn {
namespace {

QString win32Error(DWORD code)
{
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM
            | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    QString message;
    if (length > 0 && buffer) {
        message = QString::fromWCharArray(buffer, static_cast<int>(length)).trimmed();
        LocalFree(buffer);
    }
    if (message.isEmpty())
        message = QStringLiteral("Win32 error %1").arg(code);
    return message;
}

DATA_BLOB makeBlob(const QByteArray& bytes)
{
    DATA_BLOB blob;
    blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(bytes.constData()));
    blob.cbData = static_cast<DWORD>(bytes.size());
    return blob;
}

} // namespace

QByteArray SecretStore::entropy()
{
    return QByteArrayLiteral("VPNOpenWRT/secret/1");
}

bool SecretStore::clear(QString* error)
{
    // On Windows the protected blob lives entirely in secrets.bin, which
    // StateStore::clearSecrets() removes.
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
    const QByteArray entropyBytes = entropy();
    DATA_BLOB input = makeBlob(plain);
    DATA_BLOB entropyBlob = makeBlob(entropyBytes);
    DATA_BLOB output {};
    if (!CryptProtectData(&input, L"VPNOpenWRT", &entropyBlob, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error)
            *error = win32Error(GetLastError());
        return {};
    }
    const QByteArray result(reinterpret_cast<const char*>(output.pbData),
                            static_cast<int>(output.cbData));
    LocalFree(output.pbData);
    return result;
}

QByteArray SecretStore::unprotect(const QByteArray& blob, QString* error)
{
    if (blob.isEmpty()) {
        if (error)
            *error = QStringLiteral("secret blob is empty");
        return {};
    }
    const QByteArray entropyBytes = entropy();
    DATA_BLOB input = makeBlob(blob);
    DATA_BLOB entropyBlob = makeBlob(entropyBytes);
    DATA_BLOB output {};
    if (!CryptUnprotectData(&input, nullptr, &entropyBlob, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error)
            *error = win32Error(GetLastError());
        return {};
    }
    const QByteArray result(reinterpret_cast<const char*>(output.pbData),
                            static_cast<int>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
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
