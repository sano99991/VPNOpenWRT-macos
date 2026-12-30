#include "subscriptioncompat.h"

#ifdef Q_OS_ANDROID
#include "platform/android/androidbridge.h"
#endif

#include <QByteArray>
#include <QCryptographicHash>
#include <QLocale>
#include <QOperatingSystemVersion>
#include <QRegularExpression>
#include <QSettings>
#include <QSysInfo>
#include <QUrl>
#include <QUuid>

namespace vpn {
namespace SubscriptionCompat {
namespace {

QString machineSeed()
{
#ifdef Q_OS_ANDROID
    QString seed = androidbridge::deviceId();
    if (seed.trimmed().isEmpty())
        seed = QString::fromUtf8(QSysInfo::machineUniqueId());
#elif defined(Q_OS_WIN)
    QString seed = QString::fromUtf8(QSysInfo::machineUniqueId());
    QSettings machineGuid(QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography"),
                          QSettings::NativeFormat);
    seed += QLatin1Char('|') + machineGuid.value(QStringLiteral("MachineGuid")).toString();
    seed += QLatin1Char('|') + QSysInfo::machineHostName();
    seed += QLatin1Char('|') + qEnvironmentVariable("COMPUTERNAME");
#else
    QString seed = QString::fromUtf8(QSysInfo::machineUniqueId());
    seed += QLatin1Char('|') + QSysInfo::machineHostName();
    seed += QLatin1Char('|') + qEnvironmentVariable("USER");
#endif
    if (seed.trimmed().isEmpty())
        seed = QStringLiteral("VPNOpenWRT-fallback-device");
    return seed;
}

QString localeCode(const QString& language)
{
    const QString shortLang = language == QStringLiteral("system")
        ? QLocale::system().name().section(QLatin1Char('_'), 0, 0)
        : language;
    return shortLang.toUpper();
}

QString osVersion()
{
#ifdef Q_OS_ANDROID
    const QString androidRelease = androidbridge::osVersion();
    return androidRelease.isEmpty() ? QStringLiteral("Android") : androidRelease;
#else
    return QStringLiteral("%1_%2")
        .arg(QOperatingSystemVersion::current().majorVersion())
        .arg(QSysInfo::kernelVersion());
#endif
}

QString deviceModel()
{
#ifdef Q_OS_ANDROID
    const QString model = androidbridge::deviceId();
    return QStringLiteral("AndroidTV_%1_%2").arg(model, QSysInfo::currentCpuArchitecture());
#else
    const QString host = QSysInfo::machineHostName().isEmpty()
        ? qEnvironmentVariable("COMPUTERNAME", QStringLiteral("PC"))
        : QSysInfo::machineHostName();
    return QStringLiteral("%1_%2").arg(host, QSysInfo::currentCpuArchitecture());
#endif
}

bool isZeroUuid(const QString& user)
{
    const QString normalized = user.trimmed().toLower();
    return normalized == QStringLiteral("00000000-0000-0000-0000-000000000000")
        || normalized == QStringLiteral("00000000000000000000000000000000");
}

} // namespace

QString userAgent()
{
#ifdef Q_OS_ANDROID
    return QStringLiteral("Happ/4.5.3/Android/2610130940609");
#elif defined(Q_OS_WIN)
    // Providers of Happ-compatible subscriptions accept this exact client tag.
    return QStringLiteral("Happ/4.5.3/Windows/2610130940609");
#else
    return QStringLiteral("Happ/4.5.3/macOS/2610130940609");
#endif
}

QString deviceHwid()
{
    QByteArray digest = QCryptographicHash::hash(machineSeed().toUtf8(), QCryptographicHash::Sha256);
    digest.truncate(16);
    // Render as a stable version-4 UUID (the format expected by X-Hwid).
    digest[6] = static_cast<char>((digest.at(6) & 0x0f) | 0x40);
    digest[8] = static_cast<char>((digest.at(8) & 0x3f) | 0x80);
    return QUuid::fromBytes(digest).toString(QUuid::WithoutBraces);
}

QHash<QByteArray, QByteArray> headers(const QString& language)
{
    QHash<QByteArray, QByteArray> result;
    result.insert("User-Agent", userAgent().toUtf8());
    result.insert("X-App-Version", "4.5.3");
    result.insert("X-Device-Locale", localeCode(language).toUtf8());
#ifdef Q_OS_ANDROID
    result.insert("X-Device-Os", "Android");
#elif defined(Q_OS_WIN)
    result.insert("X-Device-Os", "Windows");
#else
    result.insert("X-Device-Os", "macOS");
#endif
    result.insert("X-Device-Model", deviceModel().toUtf8());
    result.insert("X-Hwid", deviceHwid().toUtf8());
    result.insert("X-Ver-Os", osVersion().toUtf8());
    result.insert("Connection", "Keep-Alive");
    // Identity avoids needing gzip decompression for small subscription bodies.
    result.insert("Accept-Encoding", "identity");
    return result;
}

bool isPlaceholderUri(const QString& uri)
{
    const QUrl url(uri.trimmed());
    if (!url.isValid())
        return false;
    const QString host = url.host().toLower();
    const bool placeholderHost = host == QStringLiteral("0.0.0.0") || host == QStringLiteral("::");
    if (!placeholderHost || url.port() != 1)
        return false;
    return isZeroUuid(url.userName()) || url.userName().isEmpty();
}

bool isProviderMessage(const QString& body)
{
    QString content = body.trimmed();
    if (!content.contains(QStringLiteral("://"))) {
        const QByteArray base64Decoded = QByteArray::fromBase64(content.toUtf8());
        if (!base64Decoded.isEmpty())
            content = QString::fromUtf8(base64Decoded);
    }
    const QString decoded = QUrl::fromPercentEncoding(content.toUtf8()).toLower();
    static const QStringList markers = {
        QStringLiteral("app not supported"),
        QStringLiteral("вы достигли лимита"),
        QStringLiteral("удалите подписку"),
        QStringLiteral("чтобы добавить новое"),
        QStringLiteral("device limit"),
        QStringLiteral("subscription limit"),
        QStringLiteral("too many devices")
    };
    for (const QString& marker : markers) {
        if (decoded.contains(marker))
            return true;
    }

    // A subscription consisting only of zero-UUID 0.0.0.0:1 entries is a
    // provider notice, not a usable server list.
    const QStringList lines = content.split(QRegularExpression(QStringLiteral("[\\r\\n]+")),
                                            Qt::SkipEmptyParts);
    int proxies = 0;
    int placeholders = 0;
    for (const QString& rawLine : lines) {
        const QString line = rawLine.trimmed();
        const bool isProxy = line.startsWith(QStringLiteral("vless://"), Qt::CaseInsensitive)
            || line.startsWith(QStringLiteral("trojan://"), Qt::CaseInsensitive)
            || line.startsWith(QStringLiteral("vmess://"), Qt::CaseInsensitive)
            || line.startsWith(QStringLiteral("ss://"), Qt::CaseInsensitive)
            || line.startsWith(QStringLiteral("hysteria2://"), Qt::CaseInsensitive)
            || line.startsWith(QStringLiteral("hy2://"), Qt::CaseInsensitive);
        if (!isProxy)
            continue;
        ++proxies;
        if (isPlaceholderUri(line))
            ++placeholders;
    }
    return proxies > 0 && proxies == placeholders;
}

} // namespace SubscriptionCompat
} // namespace vpn
