#pragma once

#include <QString>

namespace vpn {

// First global unicast IPv6 address (2000::/3, excluding Teredo), or empty.
QString detectedGlobalIpv6();

// True when the machine has at least one global unicast IPv6 address
// (loopback, link-local, unique-local and Teredo addresses do not count).
bool systemHasGlobalIpv6();

} // namespace vpn
