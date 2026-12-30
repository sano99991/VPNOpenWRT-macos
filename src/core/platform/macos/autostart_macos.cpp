#include "autostart.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QString>

namespace vpn {
namespace {

QString plistPath()
{
    return QDir::homePath() + QStringLiteral("/Library/LaunchAgents/com.vpnopenwrt.VPNOpenWRT.plist");
}

QString xmlEscape(const QString& value)
{
    QString result = value;
    result.replace(QLatin1Char('&'), QStringLiteral("&amp;"));
    result.replace(QLatin1Char('<'), QStringLiteral("&lt;"));
    result.replace(QLatin1Char('>'), QStringLiteral("&gt;"));
    result.replace(QLatin1Char('"'), QStringLiteral("&quot;"));
    result.replace(QLatin1Char('\''), QStringLiteral("&apos;"));
    return result;
}

bool runLaunchCtl(const QString& command, const QString& path, QString* error)
{
    QProcess process;
    process.start(QStringLiteral("launchctl"), {command, QStringLiteral("-w"), path});
    if (!process.waitForFinished(5000))
        return false;
    const QByteArray output = process.readAllStandardError() + process.readAllStandardOutput();
    // "service already loaded" / "Could not find service" are harmless for an
    // idempotent enable/disable.
    const QString text = QString::fromUtf8(output).trimmed();
    if (process.exitCode() != 0 && !text.contains(QStringLiteral("already loaded"),
                                                   Qt::CaseInsensitive)
        && !text.contains(QStringLiteral("Could not find service"), Qt::CaseInsensitive)) {
        if (error)
            *error = text.isEmpty() ? QStringLiteral("launchctl failed") : text;
        return false;
    }
    return true;
}

} // namespace

QString AutoStart::valueName()
{
    return QStringLiteral("com.vpnopenwrt.VPNOpenWRT");
}

QString AutoStart::commandLine()
{
    return QStringLiteral("\"%1\" --autostart")
        .arg(QDir::toNativeSeparators(QCoreApplication::applicationFilePath()));
}

bool AutoStart::isEnabled()
{
    return QFileInfo::exists(plistPath());
}

QString AutoStart::registeredCommand()
{
    QFile file(plistPath());
    if (!file.open(QIODevice::ReadOnly))
        return {};
    const QString content = QString::fromUtf8(file.readAll());
    return content.contains(QCoreApplication::applicationFilePath())
        && content.contains(QStringLiteral("--autostart"))
        ? commandLine()
        : QString();
}

bool AutoStart::setEnabled(bool enabled, QString* error)
{
    const QString path = plistPath();
    if (!enabled) {
        if (QFileInfo::exists(path)) {
            runLaunchCtl(QStringLiteral("unload"), path, nullptr);
            if (!QFile::remove(path)) {
                if (error)
                    *error = QStringLiteral("cannot remove LaunchAgent plist");
                return false;
            }
        }
        return true;
    }

    const QFileInfo info(path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (error)
            *error = QStringLiteral("cannot create LaunchAgents directory");
        return false;
    }
    const QString exe = xmlEscape(QCoreApplication::applicationFilePath());
    const QString logDir = xmlEscape(
        QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)
        + QStringLiteral("/logs"));
    const QString plist = QStringLiteral(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>\n"
        "  <key>Label</key><string>com.vpnopenwrt.VPNOpenWRT</string>\n"
        "  <key>ProgramArguments</key><array>\n"
        "    <string>%1</string><string>--autostart</string>\n"
        "  </array>\n"
        "  <key>RunAtLoad</key><true/>\n"
        "  <key>KeepAlive</key><false/>\n"
        "  <key>StandardOutPath</key><string>%2/vpnopenwrt.launchd.log</string>\n"
        "  <key>StandardErrorPath</key><string>%2/vpnopenwrt.launchd.log</string>\n"
        "</dict></plist>\n")
        .arg(exe, logDir);
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error)
            *error = file.errorString();
        return false;
    }
    file.write(plist.toUtf8());
    file.close();
    return runLaunchCtl(QStringLiteral("unload"), path, nullptr)
        && runLaunchCtl(QStringLiteral("load"), path, error);
}

QString AutoStart::bootTaskName()
{
    return QString();
}

bool AutoStart::hasBootTask()
{
    return false;
}

bool AutoStart::bootTaskMatchesCurrent()
{
    return false;
}

bool AutoStart::installBootTask(QString* error)
{
    Q_UNUSED(error);
    return false;
}

bool AutoStart::removeBootTask(QString* error)
{
    Q_UNUSED(error);
    return false;
}

bool AutoStart::requestBootTaskElevated(bool install, QString* error)
{
    Q_UNUSED(install);
    Q_UNUSED(error);
    return false;
}

} // namespace vpn
