#include "selfdiag.h"

#include "androidbridge.h"
#include "logger.h"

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

QString processMemoryLine()
{
    QFile statm(QStringLiteral("/proc/self/statm"));
    if (!statm.open(QIODevice::ReadOnly))
        return QStringLiteral("Память UI: н/д");
    const QStringList parts = QString::fromUtf8(statm.readAll()).trimmed().split(QLatin1Char(' '));
    if (parts.size() < 2)
        return QStringLiteral("Память UI: н/д");
    bool ok = false;
    const qint64 pages = parts.at(1).toLongLong(&ok);
    if (!ok)
        return QStringLiteral("Память UI: н/д");
    const qint64 kb = pages * 4;
    return QStringLiteral("Память UI: %1 МБ ( resident )").arg(kb / 1024.0, 0, 'f', 1);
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
    lines << QStringLiteral("VPNOpenWRT для Android TV — самодиагностика");
    lines << QStringLiteral("--------------------------------------------");
    lines << processMemoryLine();
    lines << QStringLiteral("Ядро (sing-box / VpnService): %1 (%2), запусков за сеанс: %3")
                 .arg(coreState, coreDetail.left(160), QString::number(coreStarts));
    lines << QStringLiteral("Состояние VpnService: %1").arg(androidbridge::vpnStatus());
    lines << QStringLiteral("Применение настроек: %1 мс; макс. задержка UI: %2 мс")
                 .arg(QString::number(lastApplyMs), QString::number(maxEventLoopLagMs));
    lines << fileSizeLine(QStringLiteral("state.json"), paths.statePath());
    lines << fileSizeLine(QStringLiteral("secrets.bin"), paths.secretsPath());
    lines << fileSizeLine(QStringLiteral("журнал"), paths.logPath());

    const QList<LogEntry> recent = Logger::instance().recent(10);
    QStringList errors;
    for (const LogEntry& entry : recent) {
        if (entry.level >= LogLevel::Error)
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
