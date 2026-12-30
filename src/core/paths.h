#pragma once

#include <QString>

namespace vpn {

// Resolves the writable locations once at startup. A portable build keeps its
// data next to the executable (portable.flag or --portable); the installed
// build uses %LOCALAPPDATA% so that secrets never roam with the profile.
class AppPaths {
public:
    static AppPaths resolve();

    bool portable = false;
    QString exeDir;
    QString dataDir;
    QString logDir;
    QString cacheDir;
    QString corePath;

    QString statePath() const;
    QString secretsPath() const;
    QString profilesDir() const;
    QString runtimeDir() const;
    QString logPath() const;
    QString generatedConfigPath() const;

    QString bundledCorePath() const;
    void ensureDirectories(QString* error = nullptr) const;

private:
    static bool detectPortable(const QString& exeDir);
};

} // namespace vpn
