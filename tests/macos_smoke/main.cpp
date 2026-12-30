#include "appstate.h"
#include "coreprocess.h"
#include "logger.h"
#include "paths.h"
#include "secretstore.h"
#include "singleinstance.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QThread>
#include <QTimer>

#include <iostream>

namespace {

int g_failures = 0;

void check(bool ok, const QString& label, const QString& detail = QString())
{
    std::cout << (ok ? "PASS: " : "FAIL: ") << label.toStdString();
    if (!detail.isEmpty())
        std::cout << " (" << detail.toStdString() << ")";
    std::cout << std::endl;
    if (!ok)
        ++g_failures;
}

QJsonObject minimalConfig(int clashPort, const QString& secret)
{
    const QByteArray json = QStringLiteral(R"({
      "log": {"level": "warn", "timestamp": true},
      "inbounds": [{
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30"],
        "mtu": 9000,
        "auto_route": false,
        "strict_route": false,
        "stack": "system",
        "dns_mode": "none"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"rules": [], "final": "direct", "auto_detect_interface": true},
      "experimental": {"clash_api": {"external_controller": "127.0.0.1:%1", "secret": "%2"}}
    })").arg(QString::number(clashPort), secret).toUtf8();
    return QJsonDocument::fromJson(json).object();
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("VPNOpenWRT"));
    app.setOrganizationName(QStringLiteral("VPNOpenWRT"));
    app.setApplicationVersion(QStringLiteral("1.0.0"));

    if (argc < 2) {
        std::cerr << "usage: macos_smoke <path-to-sing-box> [path-to-app-bundle]" << std::endl;
        return 2;
    }
    const QString coreBinary = QString::fromLocal8Bit(argv[1]);
    const QString appBinary = argc >= 3 ? QString::fromLocal8Bit(argv[2]) : QString();

    vpn::AppPaths paths = vpn::AppPaths::resolve();
    QString dirError;
    paths.ensureDirectories(&dirError);
    check(dirError.isEmpty(), "runtime directories created", dirError);
    check(paths.dataDir.startsWith(QDir::homePath()),
          "state is under the interactive user's home (not /var/root)", paths.dataDir);

    QString secretError;
    const QByteArray blob = vpn::SecretStore::protect(QByteArrayLiteral("vpn-access-key"),
                                                      &secretError);
    check(!blob.isEmpty()
              && vpn::SecretStore::unprotect(blob, &secretError) == QByteArrayLiteral("vpn-access-key"),
          "macOS Keychain protects and restores VPN key", secretError);

    auto guard = vpn::acquireSingleInstance(QStringLiteral("VPNOpenWRT-smoke"), []() {});
    check(guard != nullptr, "first instance acquires single-instance lock");
    auto duplicate = vpn::acquireSingleInstance(QStringLiteral("VPNOpenWRT-smoke"), []() {});
    check(duplicate == nullptr, "second instance is rejected without opening a new window");
    duplicate.reset();
    guard.reset();

    const QString configPath = paths.runtimeDir() + QStringLiteral("/smoke.sing-box.json");
    QFile configFile(configPath);
    if (configFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        configFile.write(QJsonDocument(minimalConfig(19091, QStringLiteral("smokesecret"))).toJson());
        configFile.close();
    }
    check(configFile.exists(), "smoke config written", configPath);

    vpn::CoreProcess core;
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    timeout.setInterval(25000);
    QObject::connect(&core, &vpn::CoreProcess::stateChanged, &loop,
                     [&](vpn::CoreProcess::State state, const QString&) {
                         if (state == vpn::CoreProcess::State::Running
                             || state == vpn::CoreProcess::State::Error)
                             loop.quit();
                     });
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);

    core.start(coreBinary, minimalConfig(19091, QStringLiteral("smokesecret")), configPath,
               QStringLiteral("smokesecret"), 19091);
    loop.exec();
    timeout.stop();
    check(core.state() == vpn::CoreProcess::State::Running,
          "privileged sing-box core started without restarting the app", core.stateDetail());

    core.stop();
    check(core.state() == vpn::CoreProcess::State::Stopped, "core stopped cleanly");

    QProcess pgrep;
    pgrep.start(QStringLiteral("pgrep"), {QStringLiteral("-fl"), configPath});
    pgrep.waitForFinished(3000);
    check(pgrep.exitCode() != 0, "no leftover privileged core process",
          QString::fromUtf8(pgrep.readAllStandardOutput()).trimmed());
    QFile::remove(configPath);
    QFile::remove(configPath + QStringLiteral(".stop"));

    check(vpn::CoreProcess::canStartWithoutPassword(),
          "CI runner uses passwordless sudo (no interactive prompt)");

    // Reset keys: Keychain item and secrets.bin must both be removable.
    QString resetError;
    const QByteArray doomedBlob = vpn::SecretStore::protect(QByteArrayLiteral("old-key"), &resetError);
    QFile doomedFile(paths.secretsPath());
    if (doomedFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        doomedFile.write(doomedBlob);
        doomedFile.close();
    }
    check(!doomedBlob.isEmpty() && vpn::SecretStore::clear(&resetError),
          "SecretStore::clear succeeded", resetError);
    check(vpn::SecretStore::unprotect(doomedBlob, &resetError).isEmpty(),
          "Keychain entry removed by SecretStore::clear");
    vpn::StateStore store(paths);
    check(store.clearSecrets(&resetError) && !QFile::exists(paths.secretsPath()),
          "StateStore::clearSecrets removes secrets.bin", resetError);

    if (!appBinary.isEmpty()) {
        // Seed Russian language and a bound VPN key in Keychain, then launch the
        // real GUI app: it must keep the same PID, language and key.
        QFile stateFile(paths.statePath());
        if (stateFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            stateFile.write(R"({"settings":{"language":"ru","routingEnabled":false,)"
                            R"("restoreActiveConnections":false},"profiles":[],"connections":[]})");
            stateFile.close();
        }
        const QByteArray keyBlob = vpn::SecretStore::protectJson(
            QJsonObject{{QStringLiteral("connections"),
                         QJsonObject{{QStringLiteral("test-conn"),
                                      QJsonObject{{QStringLiteral("privateKey"),
                                                   QStringLiteral("KEY_MARKER")}}}}}},
            &secretError);
        QFile secretsFile(paths.secretsPath());
        if (!keyBlob.isEmpty() && secretsFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            secretsFile.write(keyBlob);
            secretsFile.close();
        }

        qint64 uiPid = 0;
        const bool launched = QProcess::startDetached(
            appBinary, {}, QFileInfo(appBinary).absolutePath(), &uiPid);
        check(launched && uiPid > 0, "GUI app launched", QString::number(uiPid));
        QEventLoop waitLoop;
        QTimer::singleShot(3000, &waitLoop, &QEventLoop::quit);
        waitLoop.exec();

        QProcess ps;
        ps.start(QStringLiteral("ps"), {QStringLiteral("-p"), QString::number(uiPid),
                                        QStringLiteral("-o"), QStringLiteral("pid=")});
        ps.waitForFinished(2000);
        const QString alivePid = QString::fromUtf8(ps.readAllStandardOutput()).trimmed();
        check(!alivePid.isEmpty(), "original UI process is still alive (no privileged relaunch)",
              QString::number(uiPid));

        QFile stateAfter(paths.statePath());
        const QString stateText = stateAfter.open(QIODevice::ReadOnly)
            ? QString::fromUtf8(stateAfter.readAll())
            : QString();
        check(stateText.contains(QStringLiteral("\"ru\"")),
              "Russian UI language preserved after launch");

        const QByteArray restoredKey = vpn::SecretStore::unprotect(keyBlob, &secretError);
        check(restoredKey.contains(QByteArrayLiteral("KEY_MARKER")),
              "bound VPN key remains accessible in user Keychain", secretError);

        QProcess pgrepUi;
        pgrepUi.start(QStringLiteral("pgrep"), {QStringLiteral("-fl"), appBinary});
        pgrepUi.waitForFinished(2000);
        const QStringList uiLines = QString::fromUtf8(pgrepUi.readAllStandardOutput())
                                        .trimmed()
                                        .split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        check(uiLines.size() <= 1, "only one UI instance running",
              QString::number(uiLines.size()));

        QProcess kill;
        kill.start(QStringLiteral("kill"), {QString::number(uiPid)});
        kill.waitForFinished(2000);
        QThread::msleep(400);
    }

    std::cout << "FAILURES: " << g_failures << std::endl;
    return g_failures == 0 ? 0 : 1;
}
