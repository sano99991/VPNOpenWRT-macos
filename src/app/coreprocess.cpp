#include "coreprocess.h"

#include "logger.h"

#ifdef Q_OS_ANDROID
#include "platform/android/androidbridge.h"
#endif

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QJsonValue>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSaveFile>
#include <QUrl>

#include <algorithm>

namespace vpn {
namespace {
constexpr int kHealthIntervalMs = 350;
constexpr int kMaxHealthAttempts = 60; // ~20 seconds including reply time
constexpr int kStatsIntervalMs = 2000;

#ifdef Q_OS_MAC
QString shellQuote(const QString& value)
{
    return QStringLiteral("'%1'").arg(QString(value).replace(
        QLatin1Char('\''), QStringLiteral("'\\''")));
}

// Runs sing-box as root, but keeps the UI untouched: a root watcher stops the
// core as soon as the user-writable stop flag appears or the UI process exits.
QString macElevatedShellScript(const QString& corePath, const QString& configPath,
                               const QString& stopFlag, qint64 uiPid)
{
    return QStringLiteral(
        "rm -f %1; %2 run -c %3 --disable-color & corepid=$!; "
        "( while [ ! -f %4 ] && kill -0 %5 2>/dev/null; do sleep 0.3; done; "
        "kill -TERM $corepid 2>/dev/null ) & watcher=$!; "
        "wait $corepid; status=$?; kill $watcher 2>/dev/null; rm -f %4; exit $status")
        .arg(shellQuote(stopFlag), shellQuote(corePath), shellQuote(configPath),
             shellQuote(stopFlag), QString::number(uiPid));
}
#endif
} // namespace

#ifdef Q_OS_MAC
void CoreProcess::setSudoPassword(const QString& password)
{
    m_sudoPassword = password;
}

bool CoreProcess::canStartWithoutPassword()
{
    QProcess check;
    check.start(QStringLiteral("sudo"), {QStringLiteral("-n"), QStringLiteral("true")});
    return check.waitForFinished(1500) && check.exitCode() == 0;
}
#endif

CoreProcess::CoreProcess(QObject* parent)
    : QObject(parent)
    , m_process(new QProcess(this))
{
#ifndef Q_OS_ANDROID
    m_process->setProcessChannelMode(QProcess::MergedChannels);
    connect(m_process, &QProcess::readyReadStandardOutput, this, &CoreProcess::readProcessOutput);
    connect(m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            &CoreProcess::onProcessFinished);
    connect(m_process, &QProcess::errorOccurred, this, &CoreProcess::onProcessError);
#endif

    m_healthTimer.setInterval(kHealthIntervalMs);
    connect(&m_healthTimer, &QTimer::timeout, this, &CoreProcess::healthCheck);

    m_statsTimer.setInterval(kStatsIntervalMs);
    connect(&m_statsTimer, &QTimer::timeout, this, &CoreProcess::refreshConnections);
}

void CoreProcess::setState(State state, const QString& detail)
{
    if (m_state == state && m_detail == detail)
        return;
    m_state = state;
    m_detail = detail;
    emit stateChanged(m_state, m_detail);
}

void CoreProcess::logCoreLine(const QString& line)
{
    const QString trimmed = line.trimmed();
    if (trimmed.isEmpty())
        return;
    LogLevel level = LogLevel::Info;
    const QString lower = trimmed.toLower();
    if (lower.contains(QStringLiteral("error")) || lower.contains(QStringLiteral("fatal"))
        || lower.contains(QStringLiteral("failed")) || lower.contains(QStringLiteral("panic"))) {
        level = LogLevel::Error;
    } else if (lower.contains(QStringLiteral("warn"))) {
        level = LogLevel::Warn;
    } else if (lower.contains(QStringLiteral("debug"))) {
        level = LogLevel::Debug;
    }
    Logger::instance().log(level, QStringLiteral("[core] %1").arg(trimmed));
}

void CoreProcess::appendTail(const QString& text)
{
    m_tail += text;
    if (m_tail.size() > 8000)
        m_tail = m_tail.right(6000);
}

void CoreProcess::readProcessOutput()
{
#ifndef Q_OS_ANDROID
    const QString text = QString::fromUtf8(m_process->readAllStandardOutput());
    appendTail(text);
    for (const QString& line : text.split(QLatin1Char('\n'), Qt::SkipEmptyParts))
        logCoreLine(line);
#endif
}

void CoreProcess::cleanupConfigFile()
{
    if (m_configPath.isEmpty())
        return;
    // The generated config contains keys and passwords for the core, so it is
    // removed as soon as the core stops.
    QFile::remove(m_configPath);
}

void CoreProcess::start(const QString& corePath, const QJsonObject& config, const QString& configPath,
                        const QString& clashSecret, int clashPort)
{
    if (isActive())
        stop();

    m_corePath = corePath;
    m_configPath = configPath;
    m_secret = clashSecret;
    m_port = clashPort;
    m_stopRequested = false;
    m_tail.clear();
    m_healthAttempts = 0;
    m_healthPending = false;

    QSaveFile file(m_configPath);
    if (!file.open(QIODevice::WriteOnly)) {
        setState(State::Error,
                 tr("cannot write the core config: %1").arg(file.errorString()));
        return;
    }
    file.write(QJsonDocument(config).toJson(QJsonDocument::Indented));
    if (!file.commit()) {
        setState(State::Error, tr("cannot save the core config: %1").arg(file.errorString()));
        return;
    }

#ifdef Q_OS_ANDROID
    const QByteArray configJson = QJsonDocument(config).toJson(QJsonDocument::Compact);
    Logger::instance().info(
        QStringLiteral("starting sing-box via Android VpnService (config %1)").arg(configPath));
    const QString error = androidbridge::startVpn(QString::fromUtf8(configJson), configPath);
    if (!error.isEmpty()) {
        Logger::instance().error(QStringLiteral("VpnService failed: %1").arg(error));
        cleanupConfigFile();
        setState(State::Error, tr("Failed to start VPN: %1").arg(error));
        return;
    }
    setState(State::Starting, tr("Core is starting"));
    m_healthTimer.start();
#else
    setState(State::Starting, tr("Core is starting"));
#ifdef Q_OS_MAC
    // macOS requires root to create a utun interface. Only the core is
    // authorized — the application is never restarted, so its state, language
    // and macOS Keychain (VPN secrets) stay intact.
    const QString stopFlag = configPath + QStringLiteral(".stop");
    QFile::remove(stopFlag);
    const QString script = macElevatedShellScript(corePath, configPath, stopFlag,
                                                  QCoreApplication::applicationPid());
    QByteArray passwordBytes = m_sudoPassword.toUtf8();
    m_sudoPassword.fill(QLatin1Char('\0'));
    m_sudoPassword.clear();
    if (canStartWithoutPassword()) {
        Logger::instance().info(
            QStringLiteral("starting privileged core via sudo -n: %1 run -c %2")
                .arg(corePath, configPath));
        m_process->start(QStringLiteral("sudo"),
                         {QStringLiteral("-n"), QStringLiteral("sh"), QStringLiteral("-c"), script});
    } else if (!passwordBytes.isEmpty()) {
        Logger::instance().info(
            QStringLiteral("starting privileged core via sudo -S: %1 run -c %2")
                .arg(corePath, configPath));
        m_process->start(QStringLiteral("sudo"),
                         {QStringLiteral("-S"), QStringLiteral("-p"), QStringLiteral(""),
                          QStringLiteral("sh"), QStringLiteral("-c"), script});
        const QByteArray pipeInput = passwordBytes + QByteArrayLiteral("\n");
        std::fill(passwordBytes.begin(), passwordBytes.end(), char(0));
        passwordBytes.clear();
        QObject::connect(m_process, &QProcess::started, this, [this, pipeInput]() {
            m_process->write(pipeInput);
            m_process->closeWriteChannel();
        }, Qt::SingleShotConnection);
    } else {
        Logger::instance().warn(QStringLiteral("core start cancelled: no administrator password"));
        cleanupConfigFile();
        setState(State::Error, tr("Administrator password is required to start the core"));
        return;
    }
#else
    Logger::instance().info(
        QStringLiteral("starting core: %1 run -c %2").arg(corePath, configPath));
    m_process->start(corePath, {QStringLiteral("run"), QStringLiteral("-c"), configPath,
                                QStringLiteral("--disable-color")});
#endif
    m_healthTimer.start();
#endif
}

void CoreProcess::stop()
{
    m_stopRequested = true;
    m_healthTimer.stop();
    m_statsTimer.stop();
    m_healthPending = false;
#ifdef Q_OS_ANDROID
    androidbridge::stopVpn();
#elif defined(Q_OS_MAC)
    // Signal the root watcher to terminate sing-box; no second admin prompt.
    const QString stopFlag = m_configPath + QStringLiteral(".stop");
    QFile flag(stopFlag);
    if (flag.open(QIODevice::WriteOnly | QIODevice::Truncate))
        flag.close();
    if (m_process->state() != QProcess::NotRunning) {
        if (!m_process->waitForFinished(4000)) {
            m_process->terminate();
            if (!m_process->waitForFinished(1500))
                m_process->kill();
        }
    }
    QFile::remove(stopFlag);
    readProcessOutput();
#else
    if (m_process->state() != QProcess::NotRunning) {
        m_process->terminate();
        if (!m_process->waitForFinished(3000)) {
            m_process->kill();
            m_process->waitForFinished(1500);
        }
    }
    readProcessOutput();
#endif
    cleanupConfigFile();
    if (m_state != State::Stopped)
        setState(State::Stopped, QString());
    m_stopRequested = false;
}

void CoreProcess::onProcessError(QProcess::ProcessError error)
{
    if (error != QProcess::FailedToStart)
        return;
    m_healthTimer.stop();
    m_statsTimer.stop();
    readProcessOutput();
    cleanupConfigFile();
    const QString detail = tr("Failed to start the core: %1").arg(m_process->errorString());
    Logger::instance().error(detail);
    setState(State::Error, detail);
}

void CoreProcess::onProcessFinished(int exitCode, QProcess::ExitStatus status)
{
    m_healthTimer.stop();
    m_statsTimer.stop();
    readProcessOutput();
    cleanupConfigFile();
    if (m_stopRequested || m_state == State::Stopped)
        return;

#ifdef Q_OS_MAC
    if (m_tail.contains(QStringLiteral("Sorry, try again"), Qt::CaseInsensitive)
        || m_tail.contains(QStringLiteral("incorrect password attempt"), Qt::CaseInsensitive)
        || m_tail.contains(QStringLiteral("authentication failure"), Qt::CaseInsensitive)) {
        const QString detail = tr("Incorrect macOS administrator password");
        Logger::instance().warn(detail);
        setState(State::Error, detail);
        return;
    }
#endif
    QString detail = status == QProcess::CrashExit
        ? tr("Core crashed")
        : tr("Core exited with code %1").arg(exitCode);
    const QString tailLine = m_tail.trimmed().split(QLatin1Char('\n')).last().trimmed();
    if (!tailLine.isEmpty())
        detail += QStringLiteral(": ") + tailLine;
    Logger::instance().error(detail);
    setState(State::Error, detail);
}

void CoreProcess::healthCheck()
{
#ifndef Q_OS_ANDROID
    if (m_process->state() != QProcess::Running) {
        m_healthTimer.stop();
        return;
    }
#endif
    if (m_healthPending)
        return;
    if (++m_healthAttempts > kMaxHealthAttempts) {
        m_healthTimer.stop();
#ifdef Q_OS_MAC
        const QString detail = tr("Core did not become ready in time");
        stop();
        Logger::instance().error(detail);
        setState(State::Error, detail);
        return;
#else
        m_stopRequested = true;
#ifdef Q_OS_ANDROID
        androidbridge::stopVpn();
        cleanupConfigFile();
#else
        m_process->terminate();
#endif
        const QString detail = tr("Core did not become ready in time");
        Logger::instance().error(detail);
        setState(State::Error, detail);
        return;
#endif
    }
    m_healthPending = true;
    QNetworkRequest request(QUrl(QStringLiteral("http://127.0.0.1:%1/version").arg(m_port)));
    if (!m_secret.isEmpty())
        request.setRawHeader("Authorization", QByteArray("Bearer ") + m_secret.toUtf8());
    QNetworkReply* reply = m_network.get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        reply->deleteLater();
        m_healthPending = false;
        if (m_state != State::Starting)
            return;
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (status == 200) {
            m_healthTimer.stop();
            Logger::instance().info(QStringLiteral("core is ready"));
            setState(State::Running, QString());
            m_statsTimer.start();
            refreshConnections();
        }
    });
}

void CoreProcess::refreshConnections()
{
    if (m_state != State::Running && m_state != State::Starting)
        return;
    QNetworkRequest request(QUrl(QStringLiteral("http://127.0.0.1:%1/connections").arg(m_port)));
    if (!m_secret.isEmpty())
        request.setRawHeader("Authorization", QByteArray("Bearer ") + m_secret.toUtf8());
    QNetworkReply* reply = m_network.get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError)
            return;
        const QJsonObject object = QJsonDocument::fromJson(reply->readAll()).object();
        const qint64 upload = static_cast<qint64>(object.value(QStringLiteral("uploadTotal")).toDouble());
        const qint64 download =
            static_cast<qint64>(object.value(QStringLiteral("downloadTotal")).toDouble());
        emit trafficUpdated(upload, download);
    });
}

void CoreProcess::setSelector(const QString& selectorTag, const QString& member)
{
    if (m_state != State::Running) {
        Logger::instance().warn(
            QStringLiteral("selector %1 -> %2 skipped: core is not running").arg(selectorTag, member));
        return;
    }
    const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(selectorTag));
    QNetworkRequest request(
        QUrl(QStringLiteral("http://127.0.0.1:%1/proxies/%2").arg(m_port).arg(encoded)));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    if (!m_secret.isEmpty())
        request.setRawHeader("Authorization", QByteArray("Bearer ") + m_secret.toUtf8());
    const QByteArray body =
        QJsonDocument(QJsonObject{{QStringLiteral("name"), member}}).toJson(QJsonDocument::Compact);
    QNetworkReply* reply = m_network.put(request, body);
    connect(reply, &QNetworkReply::finished, this, [this, reply, selectorTag, member]() {
        reply->deleteLater();
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (reply->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
            Logger::instance().info(
                QStringLiteral("selector %1 switched to %2").arg(selectorTag, member));
        } else {
            Logger::instance().error(
                QStringLiteral("selector %1 -> %2 failed (%3): %4")
                    .arg(selectorTag, member, QString::number(status), reply->errorString()));
        }
    });
}

void CoreProcess::probeDelay(const QString& proxyTag)
{
    if (m_state != State::Running) {
        emit delayResult(proxyTag, -1, tr("Core is not running"));
        return;
    }
    const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(proxyTag));
    const QString testUrl =
        QString::fromLatin1(QUrl::toPercentEncoding(QStringLiteral("http://www.gstatic.com/generate_204")));
    QNetworkRequest request(QUrl(QStringLiteral("http://127.0.0.1:%1/proxies/%2/delay?timeout=4000&url=%3")
                                     .arg(m_port)
                                     .arg(encoded, testUrl)));
    if (!m_secret.isEmpty())
        request.setRawHeader("Authorization", QByteArray("Bearer ") + m_secret.toUtf8());
    QNetworkReply* reply = m_network.get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply, proxyTag]() {
        reply->deleteLater();
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QJsonObject object = QJsonDocument::fromJson(reply->readAll()).object();
        if (reply->error() == QNetworkReply::NoError && status == 200
            && object.contains(QStringLiteral("delay"))) {
            emit delayResult(proxyTag, object.value(QStringLiteral("delay")).toInt(), QString());
        } else {
            const QString message = object.value(QStringLiteral("message")).toString(
                reply->errorString());
            emit delayResult(proxyTag, -1, message);
        }
    });
}

} // namespace vpn
