#include "selfdiag.h"

#include "logger.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <psapi.h>
#include <winreg.h>

#include <QFileInfo>
#include <QHostAddress>
#include <QList>

#include <vector>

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
    ULONG size = 16 * 1024;
    std::vector<BYTE> buffer(size);
    auto* addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    ULONG result = GetAdaptersAddresses(AF_INET, 0, nullptr, addresses, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        result = GetAdaptersAddresses(AF_INET, 0, nullptr, addresses, &size);
    }
    if (result != NO_ERROR)
        return QStringLiteral("TUN-адаптер: ошибка опроса %1").arg(result);

    for (PIP_ADAPTER_ADDRESSES current = addresses; current; current = current->Next) {
        if (QString::fromWCharArray(current->FriendlyName) != QStringLiteral("vpnopenwrt"))
            continue;
        int routes = 0;
        ULONG tableSize = 0;
        if (GetIpForwardTable(nullptr, &tableSize, FALSE) == ERROR_INSUFFICIENT_BUFFER) {
            std::vector<BYTE> tableBuffer(tableSize);
            auto* table = reinterpret_cast<MIB_IPFORWARDTABLE*>(tableBuffer.data());
            if (GetIpForwardTable(table, &tableSize, FALSE) == NO_ERROR) {
                for (ULONG i = 0; i < table->dwNumEntries; ++i) {
                    if (table->table[i].dwForwardIfIndex == current->IfIndex)
                        ++routes;
                }
            }
        }
        QString dns;
        for (PIP_ADAPTER_DNS_SERVER_ADDRESS dnsAddr = current->FirstDnsServerAddress; dnsAddr;
             dnsAddr = dnsAddr->Next) {
            const QHostAddress address(reinterpret_cast<const sockaddr*>(dnsAddr->Address.lpSockaddr));
            if (!dns.isEmpty())
                dns += QStringLiteral(", ");
            dns += address.toString();
        }
        if (dns.isEmpty())
            dns = QStringLiteral("нет (локальный DNS не перехватывается)");
        return QStringLiteral("TUN vpnopenwrt: %1, маршрутов: %2, DNS: %3")
            .arg(current->OperStatus == IfOperStatusUp ? QStringLiteral("Up") : QStringLiteral("Down"))
            .arg(QString::number(routes), dns);
    }
    return QStringLiteral("TUN vpnopenwrt: не создан");
}

} // namespace

bool isFastStartupEnabled()
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power",
                      0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return false;
    DWORD value = 0, length = sizeof(value), type = REG_DWORD;
    const LONG status = RegQueryValueExW(key, L"HiberbootEnabled", nullptr, &type,
                                         reinterpret_cast<BYTE*>(&value), &length);
    RegCloseKey(key);
    return status == ERROR_SUCCESS && value != 0;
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
    lines << QStringLiteral("VPNOpenWRT 1.0.0 — самодиагностика");
    lines << QStringLiteral("--------------------------------");

    FILETIME creation, exitTime, kernel, user;
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exitTime, &kernel, &user)) {
        const quint64 kernelTicks = (static_cast<quint64>(kernel.dwHighDateTime) << 32)
                                    | kernel.dwLowDateTime;
        const quint64 userTicks = (static_cast<quint64>(user.dwHighDateTime) << 32)
                                  | user.dwLowDateTime;
        const qint64 cpuMs = static_cast<qint64>((kernelTicks + userTicks) / 10000);
        PROCESS_MEMORY_COUNTERS mem;
        mem.cb = sizeof(mem);
        const QString memText = GetProcessMemoryInfo(GetCurrentProcess(), &mem, sizeof(mem))
            ? QStringLiteral("%1 МБ").arg(mem.WorkingSetSize / (1024 * 1024))
            : QStringLiteral("н/д");
        lines << QStringLiteral("Процесс UI: PID %1, CPU %2 мс, память %3")
                     .arg(GetCurrentProcessId())
                     .arg(QString::number(cpuMs), memText);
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

    HANDLE checkMutex = CreateMutexW(nullptr, TRUE, L"Local\\VPNOpenWRT-SingleInstance-check");
    const bool singleMutex = checkMutex != nullptr && GetLastError() != ERROR_ALREADY_EXISTS;
    if (checkMutex)
        CloseHandle(checkMutex);
    lines << QStringLiteral("Один экземпляр: %1")
                 .arg(singleMutex ? QStringLiteral("активен") : QStringLiteral("не проверен"));
    lines << QStringLiteral("Быстрый запуск Windows: %1")
                 .arg(isFastStartupEnabled()
                          ? QStringLiteral("вкл. (TUN/маршруты могут сохраняться при перезагрузке)")
                          : QStringLiteral("выкл."));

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
