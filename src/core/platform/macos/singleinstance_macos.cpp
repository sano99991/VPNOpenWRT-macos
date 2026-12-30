#include "singleinstance.h"

#include <QCryptographicHash>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMetaObject>
#include <QStandardPaths>

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#include <functional>
#include <memory>
#include <utility>

namespace vpn {
namespace {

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

QString basePath(const QString& scope)
{
    const QByteArray digest = QCryptographicHash::hash(sanitizeScope(scope).toUtf8(),
                                                       QCryptographicHash::Sha256)
                                  .toHex()
                                  .left(16);
    QString runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (runtime.isEmpty())
        runtime = QDir::tempPath();
    return runtime + QStringLiteral("/VPNOpenWRT-%1").arg(QString::fromLatin1(digest));
}

void notifyExisting(const QString& socketPath)
{
    QLocalSocket socket;
    socket.connectToServer(socketPath, QIODevice::WriteOnly);
    if (!socket.waitForConnected(800))
        return;
    socket.write("show");
    socket.flush();
    socket.waitForBytesWritten(500);
    socket.disconnectFromServer();
}

} // namespace

struct SingleInstanceGuard::Impl {
    int lockFd = -1;
    QString socketPath;
    std::unique_ptr<QLocalServer> server;
    std::function<void()> onShow;
};

std::unique_ptr<SingleInstanceGuard> acquireSingleInstance(
    const QString& scope, std::function<void()> onShowRequested)
{
    const QString base = basePath(scope);
    const QString lockPath = base + QStringLiteral(".lock");
    const QString socketPath = base + QStringLiteral(".sock");

    const int fd = ::open(lockPath.toUtf8().constData(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        return nullptr;
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        if (errno == EWOULDBLOCK || errno == EAGAIN)
            notifyExisting(socketPath);
        return nullptr;
    }

    auto guard = std::make_unique<SingleInstanceGuard>();
    guard->m_impl = std::make_unique<SingleInstanceGuard::Impl>();
    guard->m_impl->lockFd = fd;
    guard->m_impl->socketPath = socketPath;
    guard->m_impl->onShow = std::move(onShowRequested);

    QFile::remove(socketPath);
    auto server = std::make_unique<QLocalServer>();
    if (server->listen(socketPath)) {
        QObject::connect(server.get(), &QLocalServer::newConnection, qApp, [server = server.get(),
                                                                             guard = guard.get()]() {
            while (server->hasPendingConnections()) {
                std::unique_ptr<QLocalSocket> socket(server->nextPendingConnection());
                socket->readAll();
                if (guard->m_impl && guard->m_impl->onShow) {
                    const auto callback = guard->m_impl->onShow;
                    QMetaObject::invokeMethod(qApp, [callback]() { callback(); },
                                              Qt::QueuedConnection);
                }
            }
        });
        guard->m_impl->server = std::move(server);
    }
    return guard;
}

SingleInstanceGuard::SingleInstanceGuard() = default;

SingleInstanceGuard::~SingleInstanceGuard()
{
    if (m_impl) {
        m_impl->server.reset();
        if (!m_impl->socketPath.isEmpty())
            QFile::remove(m_impl->socketPath);
        if (m_impl->lockFd >= 0) {
            ::flock(m_impl->lockFd, LOCK_UN);
            ::close(m_impl->lockFd);
        }
    }
}

} // namespace vpn
