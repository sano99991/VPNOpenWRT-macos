#pragma once

#include "model.h"

#include <QObject>
#include <QList>
#include <atomic>
#include <memory>

// Parallel TCP handshake latency check for every enabled connection from
// subscriptions. Runs on a small worker pool (blocking QTcpSocket with a
// 3-second timeout) so the UI event loop is never blocked and no second core
// process or temporary config with secrets is needed.
class LatencyProbe : public QObject {
    Q_OBJECT

public:
    explicit LatencyProbe(QList<vpn::Connection> connections, QObject* parent = nullptr);
    ~LatencyProbe() override;
    void start();

signals:
    void result(const QString& connectionId, int delayMs, const QString& error);
    void finished();

private:
    struct Target {
        QString id;
        QString host;
        quint16 port = 0;
    };

    void pump();
    void onWorkerDone(const QString& id, int delayMs, const QString& error);

    QList<Target> m_targets;
    int m_nextIndex = 0;
    int m_active = 0;
    int m_completed = 0;
    bool m_finished = false;
    std::shared_ptr<std::atomic_bool> m_alive;
    std::shared_ptr<std::atomic_int> m_workers;
};
