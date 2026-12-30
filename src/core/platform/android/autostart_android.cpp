#include "autostart.h"

namespace vpn {

// Android TV does not allow regular apps to register boot receivers or launch
// at login; the user starts the app from the Leanback launcher.
QString AutoStart::valueName()
{
    return QStringLiteral("VPNOpenWRT");
}

QString AutoStart::commandLine()
{
    return {};
}

bool AutoStart::isEnabled()
{
    return false;
}

bool AutoStart::setEnabled(bool enabled, QString* error)
{
    if (!enabled)
        return true;
    if (error)
        *error = QStringLiteral("autostart is not available on Android TV");
    return false;
}

QString AutoStart::registeredCommand()
{
    return {};
}

QString AutoStart::bootTaskName()
{
    return {};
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
    if (error)
        *error = QStringLiteral("boot tasks are not available on Android TV");
    return false;
}

bool AutoStart::removeBootTask(QString*)
{
    return true;
}

bool AutoStart::requestBootTaskElevated(bool, QString* error)
{
    if (error)
        *error = QStringLiteral("boot tasks are not available on Android TV");
    return false;
}

} // namespace vpn
