#include "localnetworkfix.h"

namespace vpn {

// Android VpnService builds routes and DNS itself; there is no Windows TUN
// adapter whose DNS override or stale routes need cleanup.
void clearTunDnsOverride(const QString&) {}

void cleanupStaleTun(const QString&, bool) {}

} // namespace vpn
