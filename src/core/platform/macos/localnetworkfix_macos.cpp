#include "localnetworkfix.h"

namespace vpn {

// macOS utun interfaces are created/destroyed by sing-box; there is no Windows
// registry DNS override to clear and no stale WFP/interface routes to purge.
void clearTunDnsOverride(const QString& interfaceName)
{
    Q_UNUSED(interfaceName);
}

void cleanupStaleTun(const QString& interfaceName, bool removeAdapter)
{
    Q_UNUSED(interfaceName);
    Q_UNUSED(removeAdapter);
}

} // namespace vpn
