#include "paths.h"

#ifdef Q_OS_ANDROID
#include "platform/android/androidbridge.h"
#endif

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>

namespace vpn {

bool AppPaths::detectPortable(const QString& exeDir)
{
    if (QFileInfo::exists(exeDir + QStringLiteral("/portable.flag")))
        return true;
    return QCoreApplication::arguments().contains(QStringLiteral("--portable"));
}

AppPaths AppPaths::resolve()
{
    AppPaths paths;
#ifdef Q_OS_ANDROID
    paths.exeDir = androidbridge::appFilesDir();
    paths.portable = false;
    QString base = paths.exeDir;
    if (base.isEmpty())
        base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    paths.dataDir = base.isEmpty()
        ? QDir::homePath() + QStringLiteral("/.vpnopenwrt")
        : base + QStringLiteral("/vpnopenwrt");
#else
    paths.exeDir = QCoreApplication::applicationDirPath();
    paths.portable = detectPortable(paths.exeDir);

    if (paths.portable) {
        paths.dataDir = paths.exeDir + QStringLiteral("/data");
    } else {
        QString base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        if (base.isEmpty())
            base = QDir::homePath() + QStringLiteral("/.vpnopenwrt");
        paths.dataDir = base;
    }
#endif

    paths.logDir = paths.dataDir + QStringLiteral("/logs");
    paths.cacheDir = paths.dataDir + QStringLiteral("/cache");
    paths.corePath = paths.bundledCorePath();
    return paths;
}

QString AppPaths::statePath() const
{
    return dataDir + QStringLiteral("/state.json");
}

QString AppPaths::secretsPath() const
{
    return dataDir + QStringLiteral("/secrets.bin");
}

QString AppPaths::profilesDir() const
{
    return dataDir + QStringLiteral("/profiles");
}

QString AppPaths::runtimeDir() const
{
    return dataDir + QStringLiteral("/runtime");
}

QString AppPaths::logPath() const
{
    return logDir + QStringLiteral("/vpnopenwrt.log");
}

QString AppPaths::generatedConfigPath() const
{
    return runtimeDir() + QStringLiteral("/sing-box.generated.json");
}

QString AppPaths::bundledCorePath() const
{
    const QStringList candidates = {
        exeDir + QStringLiteral("/core/sing-box.exe"),
        exeDir + QStringLiteral("/sing-box.exe"),
        exeDir + QStringLiteral("/core/sing-box"),
    };
    for (const QString& candidate : candidates) {
        if (QFileInfo::exists(candidate))
            return QDir::toNativeSeparators(candidate);
    }
    return QDir::toNativeSeparators(candidates.first());
}

void AppPaths::ensureDirectories(QString* error) const
{
    const QStringList directories = {dataDir, logDir, cacheDir, profilesDir(), runtimeDir()};
    for (const QString& directory : directories) {
        if (!QDir().mkpath(directory)) {
            if (error)
                *error = QStringLiteral("cannot create directory %1").arg(directory);
            return;
        }
    }
}

} // namespace vpn
