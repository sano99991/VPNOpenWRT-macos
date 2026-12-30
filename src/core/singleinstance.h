#pragma once

#include <QObject>
#include <QString>
#include <functional>
#include <memory>

namespace vpn {

class SingleInstanceGuard;

// Acquires a process-wide, integrity-level-independent single-instance lock.
// Returns nullptr when another instance is already running (after asking it to
// show its window). The returned guard must be kept alive for the whole process.
std::unique_ptr<SingleInstanceGuard> acquireSingleInstance(
    const QString& scope, std::function<void()> onShowRequested);

class SingleInstanceGuard {
public:
    ~SingleInstanceGuard();
    SingleInstanceGuard(const SingleInstanceGuard&) = delete;
    SingleInstanceGuard& operator=(const SingleInstanceGuard&) = delete;

    SingleInstanceGuard();

private:
    friend std::unique_ptr<SingleInstanceGuard> acquireSingleInstance(
        const QString& scope, std::function<void()> onShowRequested);
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace vpn
