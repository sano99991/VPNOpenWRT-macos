#include "ipaddress.h"

#include <QRegularExpression>
#include <QStringList>

#include <arpa/inet.h>

#include <algorithm>
#include <cstring>

namespace vpn {
namespace {

bool parseV4(const QString& text, std::array<quint8, 16>& out)
{
    in_addr addr {};
    const QByteArray bytes = text.toUtf8();
    if (inet_pton(AF_INET, bytes.constData(), &addr) != 1)
        return false;
    std::memcpy(out.data(), &addr, 4);
    return true;
}

bool parseV6(const QString& text, std::array<quint8, 16>& out)
{
    in6_addr addr {};
    const QByteArray bytes = text.toUtf8();
    if (inet_pton(AF_INET6, bytes.constData(), &addr) != 1)
        return false;
    std::memcpy(out.data(), &addr, 16);
    return true;
}

void clearHostBits(IpAddress& address)
{
    const int fullBytes = address.prefix / 8;
    const int remainder = address.prefix % 8;
    if (remainder) {
        const quint8 mask = static_cast<quint8>(0xFFu << (8 - remainder));
        address.bytes[fullBytes] &= mask;
        for (int i = fullBytes + 1; i < 16; ++i)
            address.bytes[i] = 0;
    } else {
        for (int i = fullBytes; i < 16; ++i)
            address.bytes[i] = 0;
    }
}

bool prefixEquals(const IpAddress& a, const IpAddress& b, int bits)
{
    const int fullBytes = bits / 8;
    const int remainder = bits % 8;
    for (int i = 0; i < fullBytes; ++i) {
        if (a.bytes[i] != b.bytes[i])
            return false;
    }
    if (remainder) {
        const quint8 mask = static_cast<quint8>(0xFFu << (8 - remainder));
        if ((a.bytes[fullBytes] & mask) != (b.bytes[fullBytes] & mask))
            return false;
    }
    return true;
}

} // namespace

QString IpAddress::toString() const
{
    char buffer[INET6_ADDRSTRLEN] = {};
    if (version == IpVersion::V4) {
        in_addr addr {};
        std::memcpy(&addr, bytes.data(), 4);
        if (inet_ntop(AF_INET, &addr, buffer, sizeof(buffer)) == nullptr)
            return {};
    } else {
        in6_addr addr {};
        std::memcpy(&addr, bytes.data(), 16);
        if (inet_ntop(AF_INET6, &addr, buffer, sizeof(buffer)) == nullptr)
            return {};
    }
    return QString::fromUtf8(buffer).toLower();
}

QString IpAddress::toCidr() const
{
    return toString() + QLatin1Char('/') + QString::number(prefix);
}

std::optional<IpAddress> IpAddress::parse(const QString& text)
{
    const QString value = text.trimmed();
    if (value.isEmpty() || value.contains(QLatin1Char('/')))
        return std::nullopt;

    IpAddress result;
    result.prefix = 32;
    if (parseV4(value, result.bytes)) {
        result.version = IpVersion::V4;
        return result;
    }
    if (parseV6(value, result.bytes)) {
        result.version = IpVersion::V6;
        result.prefix = 128;
        return result;
    }
    return std::nullopt;
}

std::optional<IpAddress> IpAddress::parseCidr(const QString& text, bool strict)
{
    const QString value = text.trimmed();
    if (value.isEmpty())
        return std::nullopt;

    QString addressPart = value;
    int prefix = -1;
    const int slash = value.lastIndexOf(QLatin1Char('/'));
    if (slash >= 0) {
        addressPart = value.left(slash).trimmed();
        bool ok = false;
        prefix = value.mid(slash + 1).trimmed().toInt(&ok);
        if (!ok || prefix < 0)
            return std::nullopt;
    }
    if (addressPart.isEmpty())
        return std::nullopt;

    IpAddress result;
    if (parseV4(addressPart, result.bytes)) {
        result.version = IpVersion::V4;
        result.prefix = prefix < 0 ? 32 : prefix;
    } else if (parseV6(addressPart, result.bytes)) {
        result.version = IpVersion::V6;
        result.prefix = prefix < 0 ? 128 : prefix;
    } else {
        return std::nullopt;
    }

    if (result.prefix > result.maxPrefix())
        return std::nullopt;

    if (strict) {
        IpAddress original = result;
        clearHostBits(original);
        if (original.bytes != result.bytes)
            return std::nullopt;
    }
    clearHostBits(result);
    return result;
}

bool IpAddress::isNetwork() const
{
    IpAddress copy = *this;
    clearHostBits(copy);
    return copy.bytes == bytes;
}

bool IpAddress::contains(const IpAddress& other) const
{
    if (version != other.version || prefix > other.prefix)
        return false;
    return prefixEquals(*this, other, prefix);
}

bool IpAddress::overlaps(const IpAddress& other) const
{
    if (version != other.version)
        return false;
    return prefixEquals(*this, other, std::min(prefix, other.prefix));
}

} // namespace vpn
