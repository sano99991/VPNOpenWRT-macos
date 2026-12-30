#include "latencyprobe.h"

#include <QElapsedTimer>
#include <QMetaObject>
#include <QThread>
#include <QTcpSocket>

#include <thread>

namespace {

constexpr int kConcurrency = 8;
constexpr int kTimeoutMs = 3000;

} // namespace

LatencyProbe::LatencyProbe(QList<vpn::Connection> connections, QObject* parent)
    : QObject(parent),
      m_alive(std::make_shared<std::atomic_bool>(true)),
      m_workers(std::make_shared<std::atomic_int>(0))
{
    for (const vpn::Connection& connection : connections) {
        if (!connection.enabled)
            continue;
        const QString host = connection.config.value(QStringLiteral("server")).toString().trimmed();
        int port = connection.config.value(QStringLiteral("port")).toInt();
        if (port <= 0)
            port = connection.config.value(QStringLiteral("server_port")).toInt();
        if (host.isEmpty() || port <= 0 || port > 65535)
            continue;
        m_targets.append({connection.id, host, static_cast<quint16>(port)});
    }
}

LatencyProbe::~LatencyProbe()
{
    m_alive->store(false);
    for (int i = 0; i < 400 && m_workers->load() > 0; ++i)
        QThread::msleep(10);
}

void LatencyProbe::start()
{
    if (m_targets.isEmpty()) {
        m_finished = true;
        emit finished();
        deleteLater();
        return;
    }
    pump();
}

void LatencyProbe::pump()
{
    while (m_active < kConcurrency && m_nextIndex < m_targets.size()) {
        const Target target = m_targets.at(m_nextIndex++);
        ++m_active;
        m_workers->fetch_add(1);
        std::thread worker([this, target]() {
            struct WorkerGuard {
                std::shared_ptr<std::atomic_int> counter;
                ~WorkerGuard() { counter->fetch_sub(1); }
            } guard{m_workers};
            QTcpSocket socket;
            QElapsedTimer timer;
            timer.start();
            int delay = -1;
            QString error;
            socket.connectToHost(target.host, target.port);
            if (socket.waitForConnected(kTimeoutMs)) {
                delay = static_cast<int>(timer.elapsed());
                socket.disconnectFromHost();
            } else {
                error = socket.errorString();
            }
            if (m_alive->load()) {
                QMetaObject::invokeMethod(this, [this, id = target.id, delay, error]() {
                    if (m_alive->load())
                        onWorkerDone(id, delay, error);
                }, Qt::QueuedConnection);
            }
        });
        worker.detach();
    }
}

void LatencyProbe::onWorkerDone(const QString& id, int delayMs, const QString& error)
{
    --m_active;
    ++m_completed;
    emit result(id, delayMs, error);
    if (m_completed >= m_targets.size() && !m_finished) {
        m_finished = true;
        emit finished();
        deleteLater();
    } else {
        pump();
    }
}
