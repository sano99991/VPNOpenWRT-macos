#pragma once

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QTimer>

namespace vpn {

// Supervises the sing-box process and talks to its Clash API. In this build
// the core is started as a child of the UI; the LocalSystem service that owns
// the WFP guard is a separate milestone (see docs/KNOWN-LIMITATIONS.md).
class CoreProcess : public QObject {
    Q_OBJECT

public:
    enum class State { Stopped, Starting, Running, Error };
    Q_ENUM(State)

    explicit CoreProcess(QObject* parent = nullptr);

    State state() const { return m_state; }
    QString stateDetail() const { return m_detail; }
    int clashPort() const { return m_port; }
    QString clashSecret() const { return m_secret; }
    bool isActive() const { return m_state == State::Starting || m_state == State::Running; }

    void start(const QString& corePath, const QJsonObject& config, const QString& configPath,
               const QString& clashSecret, int clashPort);
    void stop();

#ifdef Q_OS_MAC
    // Supplies the macOS account password for sudo -S; consumed once on start()
    // and wiped from memory immediately afterwards.
    void setSudoPassword(const QString& password);
    static bool canStartWithoutPassword();
#endif

    // Runtime selector switch without regenerating the config: the only state
    // change allowed while the core is running (enable/disable a connection).
    void setSelector(const QString& selectorTag, const QString& member);
    void probeDelay(const QString& proxyTag);
    void refreshConnections();

signals:
    void stateChanged(vpn::CoreProcess::State state, const QString& detail);
    void trafficUpdated(qint64 uploadBytes, qint64 downloadBytes);
    void delayResult(const QString& proxyTag, int delayMs, const QString& error);

private:
    void setState(State state, const QString& detail);
    void onProcessFinished(int exitCode, QProcess::ExitStatus status);
    void onProcessError(QProcess::ProcessError error);
    void readProcessOutput();
    void healthCheck();
    void cleanupConfigFile();
    void appendTail(const QString& text);
    void logCoreLine(const QString& line);

    QProcess* m_process = nullptr;
    QNetworkAccessManager m_network;
    QTimer m_healthTimer;
    QTimer m_statsTimer;
    State m_state = State::Stopped;
    QString m_detail;
    QString m_corePath;
    QString m_configPath;
    QString m_secret;
    int m_port = 19090;
    bool m_stopRequested = false;
    bool m_healthPending = false;
    int m_healthAttempts = 0;
    QString m_tail;
#ifdef Q_OS_MAC
    QString m_sudoPassword;
#endif
};

} // namespace vpn
