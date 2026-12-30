#include "selfdiag.h"

#include "logger.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/resource.h>
#include <unistd.h>

#include <QFileInfo>
#include <QList>

namespace vpn {
namespace {

QString fileSizeLine(const QString& label, const QString& path)
{
    const QFileInfo info(path);
    if (!info.exists())
        return QStringLiteral("%1: отсутствует").arg(label);
    return QStringLiteral("%1: %2 байт").arg(label).arg(info.size());
}

QString tunStatusLine()
{
    ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0)
        return QStringLiteral("TUN utun: ошибка опроса интерфейсов");

    QString status = QStringLiteral("TUN utun: не создан");
    for (ifaddrs* current = addresses; current; current = current->ifa_next) {
        if (!current->ifa_addr || !current->ifa_name)
            continue;
        if (current->ifa_addr->sa_family != AF_INET)
            continue;
        const QString name = QString::fromLatin1(current->ifa_name);
        if (!name.startsWith(QStringLiteral("utun")))
            continue;
        char text[INET_ADDRSTRLEN] = {};
        const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(current->ifa_addr);
        if (inet_ntop(AF_INET, &sa->sin_addr, text, sizeof(text)) == nullptr)
            continue;
        if (QString::fromLatin1(text) == QStringLiteral("172.19.0.1")) {
            status = QStringLiteral("TUN %1: %2, адрес %3")
                         .arg(name,
                              (current->ifa_flags & IFF_UP) ? QStringLiteral("Up")
                                                            : QStringLiteral("Down"),
                              QString::fromLatin1(text));
            break;
        }
    }
    freeifaddrs(addresses);
    return status;
}

} // namespace

bool isFastStartupEnabled()
{
    return false;
}

SelfDiagnosticsReport collectSelfDiagnostics(const AppPaths& paths,
                                              const QString& coreState,
                                              const QString& coreDetail,
                                              int coreStarts,
                                              qint64 lastApplyMs,
                                              qint64 maxEventLoopLagMs)
{
    SelfDiagnosticsReport report;
    QStringList lines;
    lines << QStringLiteral("VPNOpenWRT для macOS — самодиагностика");
    lines << QStringLiteral("--------------------------------------");

    rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) == 0) {
        const qint64 cpuMs = static_cast<qint64>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1000
            + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1000;
        const qint64 memoryMb = usage.ru_maxrss / 1024;
        lines << QStringLiteral("Процесс UI: PID %1, CPU %2 мс, память (пик) %3 МБ")
                     .arg(QString::number(getpid()), QString::number(cpuMs),
                          QString::number(memoryMb));
    }
    lines << QStringLiteral("Ядро: %1 (%2), запусков за сеанс: %3")
                 .arg(coreState, coreDetail.left(160), QString::number(coreStarts));
    lines << QStringLiteral("Применение настроек: %1 мс; макс. задержка UI: %2 мс")
                 .arg(QString::number(lastApplyMs), QString::number(maxEventLoopLagMs));
    lines << tunStatusLine();
    lines << fileSizeLine(QStringLiteral("state.json"), paths.statePath());
    lines << fileSizeLine(QStringLiteral("secrets.bin"), paths.secretsPath());
    lines << fileSizeLine(QStringLiteral("журнал"), paths.logPath());
    lines << fileSizeLine(QStringLiteral("журнал.1"), paths.logPath() + QStringLiteral(".1"));
    lines << QStringLiteral("Автозапуск (LaunchAgent): %1")
                 .arg(QStringLiteral("доступен"));

    const QList<LogEntry> recent = Logger::instance().recent(10);
    QStringList errors;
    for (const LogEntry& entry : recent) {
        if (entry.level >= LogLevel::Error || entry.message.contains(QStringLiteral("latency for"),
                                                                     Qt::CaseInsensitive))
            errors.append(entry.message.left(180));
    }
    lines << QStringLiteral("Последние ошибки: %1")
                 .arg(errors.isEmpty() ? QStringLiteral("нет") : errors.join(QStringLiteral(" | ")));

    report.healthy = maxEventLoopLagMs < 3000 && lastApplyMs < 5000
        && coreState != QStringLiteral("Error");
    report.text = lines.join(QLatin1Char('\n'));
    return report;
}

} // namespace vpn
