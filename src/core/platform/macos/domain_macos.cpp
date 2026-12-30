#include "domain.h"

#include "errors.h"

#include <QRegularExpression>
#include <QStringList>
#include <QUrl>

namespace vpn {
namespace {

QString idnToAscii(const QString& value)
{
    // Qt on macOS is built with ICU, so QUrl::toAce implements IDNA/UTS #46.
    return QUrl::toAce(value).toLower();
}

const QRegularExpression& labelPattern()
{
    static const QRegularExpression re(
        QStringLiteral("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"));
    return re;
}

} // namespace

bool isValidId(const QString& value)
{
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9._-]{0,63}$"));
    return re.match(value).hasMatch();
}

QString normalizeConnectionRef(const QString& raw)
{
    if (!isValidId(raw))
        throw RuleModelError(QStringLiteral("invalid connection ref: %1").arg(raw));
    return raw;
}

QString normalizeDomain(const QString& raw)
{
    QString value = raw.trimmed().toLower();
    if (value.isEmpty())
        throw RuleModelError(QStringLiteral("domain is empty"));

    if (value.startsWith(QStringLiteral("*.")))
        value = value.mid(2);
    if (value.endsWith(QLatin1Char('.')))
        value.chop(1);
    if (value.isEmpty())
        throw RuleModelError(QStringLiteral("invalid domain: %1").arg(raw));

    static const QRegularExpression forbidden(QStringLiteral("[\\s/:?#@\\[\\]]"));
    if (value.contains(forbidden))
        throw RuleModelError(
            QStringLiteral("domain must not contain URL parts, port or spaces: %1").arg(raw));

    const QString ascii = idnToAscii(value);
    if (ascii.isEmpty())
        throw RuleModelError(QStringLiteral("invalid internationalised domain: %1").arg(raw));
    if (ascii.size() > 253)
        throw RuleModelError(QStringLiteral("domain is too long: %1").arg(raw));

    const QStringList labels = ascii.split(QLatin1Char('.'), Qt::KeepEmptyParts);
    if (labels.size() < 2)
        throw RuleModelError(QStringLiteral("single-label domains are not allowed: %1").arg(raw));
    for (const QString& label : labels) {
        if (!labelPattern().match(label).hasMatch())
            throw RuleModelError(
                QStringLiteral("invalid label '%1' in domain %2").arg(label, raw));
    }

    const QString& tld = labels.constLast();
    bool numeric = !tld.isEmpty();
    for (const QChar ch : tld) {
        if (!ch.isDigit()) {
            numeric = false;
            break;
        }
    }
    if (numeric)
        throw RuleModelError(
            QStringLiteral("IP literals and numeric TLDs are not domains: %1").arg(raw));

    return ascii;
}

} // namespace vpn
