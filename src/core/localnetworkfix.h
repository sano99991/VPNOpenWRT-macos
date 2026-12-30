#pragma once

#include <QString>

namespace vpn {

// sing-box's auto_route assigns 172.19.0.2 as the TUN adapter's DNS server even
// when dns_mode=none. That overrides Windows' own DNS/LLMNR/mDNS order and
// breaks corporate/internal names such as RS-main-*.gd.local. Clear the DNS
// server list on the TUN interface so Windows resolves local names exactly as
// it does with VPN turned off.
void clearTunDnsOverride(const QString& interfaceName);

// Removes lingering routes (and optionally the adapter itself) left behind by
// an abruptly terminated core or Windows Fast Startup.
void cleanupStaleTun(const QString& interfaceName, bool removeAdapter);

} // namespace vpn
