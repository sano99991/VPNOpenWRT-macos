#include "localnetworkfix.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <netioapi.h>
#include <winreg.h>

#include <string>
#include <vector>

namespace vpn {

void clearTunDnsOverride(const QString& interfaceName)
{
    const std::wstring target = interfaceName.toStdWString();
    ULONG size = 16 * 1024;
    std::vector<BYTE> buffer(size);
    PIP_ADAPTER_ADDRESSES addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    const ULONG result = GetAdaptersAddresses(AF_INET, 0, nullptr, addresses, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        if (GetAdaptersAddresses(AF_INET, 0, nullptr, addresses, &size) != NO_ERROR)
            return;
    } else if (result != NO_ERROR) {
        return;
    }

    for (PIP_ADAPTER_ADDRESSES current = addresses; current; current = current->Next) {
        if (target != current->FriendlyName)
            continue;
        const std::wstring adapterGuid = QString::fromLatin1(current->AdapterName).toStdWString();
        const std::wstring keyPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\")
                                   + adapterGuid;
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
            const wchar_t empty[] = L"";
            RegSetValueExW(key, L"NameServer", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(empty), sizeof(empty));
            RegSetValueExW(key, L"DhcpNameServer", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(empty), sizeof(empty));
            RegCloseKey(key);
        }
        HMODULE dnsapi = LoadLibraryW(L"dnsapi.dll");
        if (dnsapi) {
            using FlushFn = void(WINAPI*)();
            auto flush = reinterpret_cast<FlushFn>(GetProcAddress(dnsapi, "DnsFlushResolverCache"));
            if (flush)
                flush();
            FreeLibrary(dnsapi);
        }
        return;
    }
}

void cleanupStaleTun(const QString& interfaceName, bool removeAdapter)
{
    const std::wstring target = interfaceName.toStdWString();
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
        return;

    DWORD tunIndex = 0;
    for (PIP_ADAPTER_ADDRESSES current = addresses; current; current = current->Next) {
        if (target == current->FriendlyName) {
            tunIndex = current->IfIndex;
            break;
        }
    }
    if (tunIndex == 0)
        return;

    // Delete all IPv4 routes owned by the stale TUN interface.
    ULONG tableSize = 0;
    if (GetIpForwardTable(nullptr, &tableSize, FALSE) == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<BYTE> tableBuffer(tableSize);
        auto* table = reinterpret_cast<MIB_IPFORWARDTABLE*>(tableBuffer.data());
        if (GetIpForwardTable(table, &tableSize, FALSE) == NO_ERROR) {
            for (ULONG i = 0; i < table->dwNumEntries; ++i) {
                if (table->table[i].dwForwardIfIndex == tunIndex)
                    DeleteIpForwardEntry(&table->table[i]);
            }
        }
    }
    FlushIpNetTable(tunIndex);

    if (removeAdapter) {
        const std::wstring command = L"netsh interface delete interface name=\"" + target + L"\"";
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi = {};
        std::vector<wchar_t> cmd(command.begin(), command.end());
        cmd.push_back(L'\0');
        if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

} // namespace vpn
