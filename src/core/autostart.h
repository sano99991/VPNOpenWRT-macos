#pragma once

#include <QString>

namespace vpn {

// HKCU Run entry: no UAC prompt, per-user, removed by the uninstaller and by
// the "launch at login" switch.
class AutoStart {
public:
    static QString valueName();
    static QString commandLine();
    static bool isEnabled();
    static bool setEnabled(bool enabled, QString* error = nullptr);
    static QString registeredCommand();

    // Optional Task Scheduler task triggered at computer startup (ONSTART).
    // Creating an ONSTART task requires elevation; call installBootTask() from
    // an elevated process or via requestBootTaskElevated().
    static QString bootTaskName();
    static bool hasBootTask();
    static bool bootTaskMatchesCurrent();
    static bool installBootTask(QString* error = nullptr);
    static bool removeBootTask(QString* error = nullptr);
    static bool requestBootTaskElevated(bool install, QString* error = nullptr);
};

} // namespace vpn
