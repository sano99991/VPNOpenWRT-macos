#include "singleinstance.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>

#include <QMetaObject>
#include <QThread>
#include <atomic>
#include <thread>

namespace vpn {
namespace {

struct LocalSecurity {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    SECURITY_ATTRIBUTES attributes {};

    LocalSecurity()
    {
        ULONG length = 0;
        // GenericAll for Everyone on a local-only mutex/pipe carrying just "show".
        // This lets elevated and non-elevated instances of the same user see each
        // other, which Windows UIPI otherwise prevents.
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;GA;;;WD)", SDDL_REVISION_1, &descriptor, &length)) {
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = descriptor;
            attributes.bInheritHandle = FALSE;
        }
    }
    ~LocalSecurity()
    {
        if (descriptor)
            LocalFree(descriptor);
    }
};

QString sanitizeScope(const QString& scope)
{
    QString out;
    for (const QChar ch : scope) {
        const ushort code = ch.unicode();
        if ((code >= 'a' && code <= 'z') || (code >= 'A' && code <= 'Z')
            || (code >= '0' && code <= '9') || ch == QLatin1Char('_') || ch == QLatin1Char('-'))
            out.append(ch);
        else
            out.append(QLatin1Char('_'));
    }
    return out.isEmpty() ? QStringLiteral("default") : out;
}

QString mutexName(const QString& scope)
{
    return QStringLiteral("Local\\VPNOpenWRT-SingleInstance-%1").arg(sanitizeScope(scope));
}

QString pipeName(const QString& scope)
{
    return QStringLiteral("\\\\.\\pipe\\VPNOpenWRT-SingleInstance-%1").arg(sanitizeScope(scope));
}

void notifyExisting(const QString& scope)
{
    LocalSecurity security;
    const std::wstring pipe = pipeName(scope).toStdWString();
    for (int attempt = 0; attempt < 10; ++attempt) {
        HANDLE handle = CreateFileW(pipe.c_str(), GENERIC_WRITE, 0,
                                    security.descriptor ? &security.attributes : nullptr,
                                    OPEN_EXISTING, 0, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            QThread::msleep(80);
            continue;
        }
        const char message[] = "show";
        DWORD written = 0;
        WriteFile(handle, message, sizeof(message) - 1, &written, nullptr);
        CloseHandle(handle);
        return;
    }
}

} // namespace

struct SingleInstanceGuard::Impl {
    HANDLE mutex = nullptr;
    HANDLE pipe = nullptr;
    std::thread listener;
    std::atomic_bool stopping {false};
    std::function<void()> onShow;

    ~Impl()
    {
        stopping.store(true);
        if (pipe)
            CloseHandle(pipe);
        if (listener.joinable())
            listener.join();
        if (mutex)
            CloseHandle(mutex);
    }

    void listen()
    {
        while (!stopping.load()) {
            const BOOL connected = ConnectNamedPipe(pipe, nullptr);
            if (!connected) {
                const DWORD error = GetLastError();
                if (error == ERROR_PIPE_CONNECTED) {
                    // client connected before ConnectNamedPipe was called
                } else if (error == ERROR_NO_DATA || error == ERROR_BROKEN_PIPE
                           || error == ERROR_INVALID_HANDLE || stopping.load()) {
                    break;
                } else {
                    continue;
                }
            }
            char buffer[64];
            DWORD read = 0;
            ReadFile(pipe, buffer, sizeof(buffer) - 1, &read, nullptr);
            DisconnectNamedPipe(pipe);
            if (read > 0 && onShow)
                onShow();
        }
    }
};

std::unique_ptr<SingleInstanceGuard> acquireSingleInstance(
    const QString& scope, std::function<void()> onShowRequested)
{
    LocalSecurity security;
    const std::wstring mutex = mutexName(scope).toStdWString();
    HANDLE handle = CreateMutexW(security.descriptor ? &security.attributes : nullptr,
                                 FALSE, mutex.c_str());
    if (!handle)
        return nullptr;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(handle);
        notifyExisting(scope);
        return nullptr;
    }

    auto guard = std::make_unique<SingleInstanceGuard>();
    guard->m_impl = std::make_unique<SingleInstanceGuard::Impl>();
    guard->m_impl->mutex = handle;
    guard->m_impl->onShow = std::move(onShowRequested);

    const std::wstring pipe = pipeName(scope).toStdWString();
    guard->m_impl->pipe = CreateNamedPipeW(
        pipe.c_str(), PIPE_ACCESS_INBOUND,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1, 256, 256, 0, security.descriptor ? &security.attributes : nullptr);
    if (guard->m_impl->pipe != INVALID_HANDLE_VALUE)
        guard->m_impl->listener = std::thread(&SingleInstanceGuard::Impl::listen, guard->m_impl.get());
    else
        guard->m_impl->pipe = nullptr;
    return guard;
}

SingleInstanceGuard::SingleInstanceGuard() = default;
SingleInstanceGuard::~SingleInstanceGuard() = default;

} // namespace vpn
