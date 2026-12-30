#pragma once

#include <QString>
#include <array>
#include <optional>

namespace vpn {

enum class IpVersion { V4 = 4, V6 = 6 };

// An address together with a prefix length. A host address uses /32 or /128.
struct IpAddress {
    IpVersion version = IpVersion::V4;
    std::array<quint8, 16> bytes{};
    int prefix = 32;

    int maxPrefix() const { return version == IpVersion::V4 ? 32 : 128; }
    QString toString() const;
    QString toCidr() const;

    // Parses a plain address. Returns std::nullopt on any syntax error.
    static std::optional<IpAddress> parse(const QString& text);
    // Parses an address or CIDR. Host bits are cleared unless strict is set.
    static std::optional<IpAddress> parseCidr(const QString& text, bool strict = false);

    bool isNetwork() const;
    bool contains(const IpAddress& other) const;
    bool overlaps(const IpAddress& other) const;

    bool operator==(const IpAddress& other) const = default;
};

} // namespace vpn
