#include "networkdetect.h"

#include <QHostAddress>
#include <QNetworkInterface>
#include <QString>

namespace vpn {

QString detectedGlobalIpv6()
{
    const QList<QHostAddress> addresses = QNetworkInterface::allAddresses();
    for (const QHostAddress& address : addresses) {
        if (address.protocol() != QAbstractSocket::IPv6Protocol || address.isLoopback())
            continue;
        const QIPv6Address ipv6 = address.toIPv6Address();
        const quint8 first = static_cast<quint8>((ipv6.c[0] >> 24) & 0xff);
        // Only 2000::/3 is global unicast; skips fc00::/7 (incl. TUN fdfe::),
        // fe80::/10 link-local and ::1.
        if ((first & 0xe0) != 0x20)
            continue;
        // 2001::/32 is Teredo, not a real global IPv6 connection.
        if ((ipv6.c[0] & 0xffff0000u) == 0x20010000u)
            continue;
        return address.toString();
    }
    return {};
}

bool systemHasGlobalIpv6()
{
    return !detectedGlobalIpv6().isEmpty();
}

} // namespace vpn
