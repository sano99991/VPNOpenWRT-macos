#pragma once

#include <QString>

namespace vpn {

// Normalises a host name to lower-case ACE (punycode). Throws RuleModelError.
QString normalizeDomain(const QString& raw);

// Validates a symbolic connection reference / id.
QString normalizeConnectionRef(const QString& raw);
bool isValidId(const QString& value);

} // namespace vpn
