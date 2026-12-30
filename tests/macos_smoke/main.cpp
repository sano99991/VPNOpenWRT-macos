#include "coreprocess.h"
#include "logger.h"
#include "paths.h"
#include "secretstore.h"
#include "singleinstance.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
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
        std::cerr << "usage: macos_smoke <path-to-sing-box>" << std::endl;
        return 2;
    }
    const QString coreBinary = QString::fromLocal8Bit(argv[1]);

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

    std::cout << "FAILURES: " << g_failures << std::endl;
    return g_failures == 0 ? 0 : 1;
}
