#include "singleinstance.h"

namespace vpn {

struct SingleInstanceGuard::Impl {};

SingleInstanceGuard::SingleInstanceGuard() = default;
SingleInstanceGuard::~SingleInstanceGuard() = default;

// Android launches the activity with singleTask, so the OS already guarantees a
// single instance and delivers new intents to the existing task.
std::unique_ptr<SingleInstanceGuard> acquireSingleInstance(
    const QString&, std::function<void()>)
{
    return std::make_unique<SingleInstanceGuard>();
}

} // namespace vpn
