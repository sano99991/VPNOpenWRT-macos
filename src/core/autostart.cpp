#include "autostart.h"

#include <QCoreApplication>
#include <QDir>
#include <QProcess>
#include <QSettings>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

namespace vpn {
namespace {

const char* kRunKey = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";

QSettings runKey()
{
    return QSettings(QString::fromLatin1(kRunKey), QSettings::NativeFormat);
}

} // namespace

QString AutoStart::valueName()
{
    return QStringLiteral("VPNOpenWRT");
}

QString AutoStart::commandLine()
{
    const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    return QStringLiteral("\"%1\" --autostart").arg(exe);
}

static QString escapeForCommandLine(const QString& value)
{
    QString result;
    for (const QChar ch : value) {
        if (ch == QLatin1Char('"'))
            result += QStringLiteral("\\\"");
        else
            result += ch;
    }
    return result;
}

bool AutoStart::isEnabled()
{
    QSettings settings = runKey();
    return settings.contains(valueName());
}

QString AutoStart::registeredCommand()
{
    QSettings settings = runKey();
    return settings.value(valueName()).toString();
}

bool AutoStart::setEnabled(bool enabled, QString* error)
{
    QSettings settings = runKey();
    if (enabled) {
        settings.setValue(valueName(), commandLine());
        settings.sync();
        if (settings.status() != QSettings::NoError) {
            if (error)
                *error = QStringLiteral("cannot write the HKCU Run entry");
            return false;
        }
        return true;
    }
    settings.remove(valueName());
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        if (error)
            *error = QStringLiteral("cannot remove the HKCU Run entry");
        return false;
    }
    return true;
}

QString AutoStart::bootTaskName()
{
    return QStringLiteral("VPNOpenWRT-Startup");
}

bool AutoStart::hasBootTask()
{
    QProcess process;
    process.start(QStringLiteral("schtasks.exe"),
                  {QStringLiteral("/Query"), QStringLiteral("/TN"), bootTaskName(),
                   QStringLiteral("/FO"), QStringLiteral("CSV"), QStringLiteral("/NH")});
    if (!process.waitForFinished(5000))
        return false;
    return process.exitCode() == 0
        && QString::fromUtf8(process.readAllStandardOutput()).contains(bootTaskName());
}

bool AutoStart::bootTaskMatchesCurrent()
{
    QProcess process;
    process.start(QStringLiteral("schtasks.exe"),
                  {QStringLiteral("/Query"), QStringLiteral("/TN"), bootTaskName(),
                   QStringLiteral("/XML")});
    if (!process.waitForFinished(5000) || process.exitCode() != 0)
        return false;
    const QString xml = QString::fromUtf8(process.readAllStandardOutput());
    return xml.contains(QDir::toNativeSeparators(QCoreApplication::applicationFilePath()),
                        Qt::CaseInsensitive);
}

bool AutoStart::installBootTask(QString* error)
{
    QProcess process;
    process.start(QStringLiteral("schtasks.exe"),
                  {QStringLiteral("/Create"), QStringLiteral("/TN"), bootTaskName(),
                   QStringLiteral("/TR"), commandLine(), QStringLiteral("/SC"),
                   QStringLiteral("/ONSTART"), QStringLiteral("/RL"),
                   QStringLiteral("/LIMITED"), QStringLiteral("/F")});
    if (!process.waitForFinished(8000) || process.exitCode() != 0) {
        const QString detail = QString::fromUtf8(process.readAllStandardError()
                                                 + process.readAllStandardOutput()).trimmed();
        if (error)
            *error = detail.isEmpty() ? QStringLiteral("cannot create startup task") : detail;
        return false;
    }
    return true;
}

bool AutoStart::removeBootTask(QString* error)
{
    QProcess process;
    process.start(QStringLiteral("schtasks.exe"),
                  {QStringLiteral("/Delete"), QStringLiteral("/TN"), bootTaskName(),
                   QStringLiteral("/F")});
    if (!process.waitForFinished(8000) || process.exitCode() != 0) {
        const QString detail = QString::fromUtf8(process.readAllStandardError()
                                                 + process.readAllStandardOutput()).trimmed();
        if (error)
            *error = detail.isEmpty() ? QStringLiteral("cannot remove startup task") : detail;
        return false;
    }
    return true;
}

bool AutoStart::requestBootTaskElevated(bool install, QString* error)
{
    if (install ? hasBootTask() : !hasBootTask())
        return true;
    if (install && installBootTask(error))
        return true;
    if (!install && removeBootTask(error))
        return true;

    const QString params = install
        ? QStringLiteral("/Create /TN \"%1\" /TR \"%2\" /SC ONSTART /RL LIMITED /F")
              .arg(bootTaskName(), escapeForCommandLine(commandLine()))
        : QStringLiteral("/Delete /TN \"%1\" /F").arg(bootTaskName());
    const std::wstring wideParams = params.toStdWString();
    const HINSTANCE result = ShellExecuteW(nullptr, L"runas", L"schtasks.exe",
                                           wideParams.c_str(), nullptr, SW_HIDE);
    if (reinterpret_cast<quintptr>(result) <= 32) {
        if (error)
            *error = QStringLiteral("UAC was cancelled");
        return false;
    }
    return true;
}

} // namespace vpn
