#include "ruleengine.h"

#include "domain.h"
#include "errors.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

#include <algorithm>
#include <map>
#include <optional>

namespace vpn {
namespace {

QJsonArray arrayOrEmpty(const QJsonObject& object, const QString& key, const QString& where)
{
    const QJsonValue value = object.value(key);
    if (value.isUndefined())
        return {};
    if (!value.isArray())
        throw RuleModelError(QStringLiteral("%1: %2 must be an array").arg(where, key));
    return value.toArray();
}

QSet<QString> keySet(const QJsonObject& object)
{
    QSet<QString> result;
    for (const QString& key : object.keys())
        result.insert(key);
    return result;
}

QString unexpectedKeys(const QSet<QString>& actual, const QSet<QString>& allowed)
{
    QStringList extra;
    for (const QString& key : actual) {
        if (!allowed.contains(key))
            extra.append(key);
    }
    extra.sort();
    return extra.join(QStringLiteral(", "));
}

struct PatternRecord {
    enum class Kind { Domain, Ip };
    int ruleIndex = 0;
    QString ruleId;
    Target target;
    Kind kind = Kind::Domain;
    QString domain;
    bool exact = false;
    int labels = 0;
    QString source;
    IpAddress network;
    QString cidr;
    int version = 4;
    int prefixlen = 0;
};

bool domainBetter(const PatternRecord& a, const PatternRecord& b)
{
    if (a.labels != b.labels)
        return a.labels > b.labels;
    if (a.exact != b.exact)
        return a.exact;
    return a.ruleIndex < b.ruleIndex;
}

bool ipBetter(const PatternRecord& a, const PatternRecord& b)
{
    if (a.prefixlen != b.prefixlen)
        return a.prefixlen > b.prefixlen;
    return a.ruleIndex < b.ruleIndex;
}

bool domainMatches(const PatternRecord& pattern, const QString& host)
{
    if (pattern.exact)
        return host == pattern.domain;
    return host == pattern.domain || host.endsWith(QLatin1Char('.') + pattern.domain);
}

QList<PatternRecord> buildRecords(const RoutingProfile& profile,
                                  const QHash<QString, QStringList>& lists)
{
    QList<PatternRecord> records;
    for (int index = 0; index < profile.rules.size(); ++index) {
        const Rule& rule = profile.rules.at(index);
        if (!rule.enabled)
            continue;

        auto base = [&]() {
            PatternRecord record;
            record.ruleIndex = index;
            record.ruleId = rule.id;
            record.target = rule.target;
            return record;
        };

        for (const QString& domain : rule.addresses.domains) {
            PatternRecord record = base();
            record.kind = PatternRecord::Kind::Domain;
            record.domain = domain;
            record.exact = false;
            record.labels = domain.count(QLatin1Char('.')) + 1;
            record.source = QStringLiteral("explicit");
            records.append(record);
        }

        for (const QString& listId : rule.addresses.readyLists) {
            const QStringList patterns = lists.value(listId);
            for (const QString& entry : patterns) {
                if (entry.isEmpty())
                    continue;
                const bool exact = entry.startsWith(QLatin1Char('='));
                const QString raw = exact ? entry.mid(1) : entry;
                QString domain;
                try {
                    domain = normalizeDomain(raw);
                } catch (const RuleModelError&) {
                    continue;
                }
                PatternRecord record = base();
                record.kind = PatternRecord::Kind::Domain;
                record.domain = domain;
                record.exact = exact;
                record.labels = domain.count(QLatin1Char('.')) + 1;
                record.source = QStringLiteral("list:%1").arg(listId);
                records.append(record);
            }
        }

        for (const QString& cidr : rule.addresses.ipCidrs) {
            const auto network = IpAddress::parseCidr(cidr);
            if (!network.has_value())
                continue;
            PatternRecord record = base();
            record.kind = PatternRecord::Kind::Ip;
            record.network = *network;
            record.cidr = network->toCidr();
            record.version = network->version == IpVersion::V4 ? 4 : 6;
            record.prefixlen = network->prefix;
            record.source = QStringLiteral("explicit");
            records.append(record);
        }

        // Telegram Desktop connects directly to Telegram IP ranges in addition
        // to resolving *.telegram.org. Route those IPs through the same rule so
        // the desktop client uses the selected VPN connection consistently.
        if (rule.addresses.readyLists.contains(QStringLiteral("telegram"))) {
            static const QStringList telegramCidrs = {
                QStringLiteral("91.108.4.0/22"),
                QStringLiteral("91.108.8.0/22"),
                QStringLiteral("91.108.12.0/22"),
                QStringLiteral("91.108.16.0/22"),
                QStringLiteral("91.108.56.0/22"),
                QStringLiteral("149.154.160.0/20")
            };
            for (const QString& cidr : telegramCidrs) {
                const auto network = IpAddress::parseCidr(cidr);
                if (!network.has_value())
                    continue;
                PatternRecord record = base();
                record.kind = PatternRecord::Kind::Ip;
                record.network = *network;
                record.cidr = network->toCidr();
                record.version = network->version == IpVersion::V4 ? 4 : 6;
                record.prefixlen = network->prefix;
                record.source = QStringLiteral("list:telegram");
                records.append(record);
            }
        }
    }
    return records;
}

std::optional<PatternRecord> winnerDomain(const QList<PatternRecord>& records, const QString& host)
{
    std::optional<PatternRecord> winner;
    for (const PatternRecord& record : records) {
        if (record.kind != PatternRecord::Kind::Domain || !domainMatches(record, host))
            continue;
        if (!winner.has_value() || domainBetter(record, *winner))
            winner = record;
    }
    return winner;
}

std::optional<PatternRecord> winnerIp(const QList<PatternRecord>& records, const IpAddress& address)
{
    std::optional<PatternRecord> winner;
    for (const PatternRecord& record : records) {
        if (record.kind != PatternRecord::Kind::Ip)
            continue;
        if (record.version != (address.version == IpVersion::V4 ? 4 : 6))
            continue;
        if (!record.network.contains(address))
            continue;
        if (!winner.has_value() || ipBetter(record, *winner))
            winner = record;
    }
    return winner;
}

QStringList domainAncestors(const QString& domain)
{
    QStringList result;
    QString current = domain;
    while (!current.isEmpty()) {
        result.append(current);
        const int dot = current.indexOf(QLatin1Char('.'));
        if (dot < 0)
            break;
        current = current.mid(dot + 1);
    }
    return result;
}

struct DomainIndex {
    QSet<QString> exact;
    QSet<QString> suffix;
    QHash<QString, QList<const PatternRecord*>> exactByAncestor;
    QHash<QString, QList<const PatternRecord*>> suffixByAncestor;
};

DomainIndex buildDomainIndex(const QList<PatternRecord>& records)
{
    DomainIndex index;
    for (const PatternRecord& record : records) {
        if (record.exact) {
            index.exact.insert(record.domain);
            for (const QString& ancestor : domainAncestors(record.domain))
                index.exactByAncestor[ancestor].append(&record);
        } else {
            index.suffix.insert(record.domain);
            for (const QString& ancestor : domainAncestors(record.domain))
                index.suffixByAncestor[ancestor].append(&record);
        }
    }
    return index;
}

struct DomainOverlapResult {
    int count = 0;
    QList<ConflictExample> examples;
};

DomainOverlapResult findDomainOverlaps(const QList<PatternRecord>& aDomains,
                                       const QList<PatternRecord>& bDomains,
                                       const QList<PatternRecord>& allRecords,
                                       QSet<const PatternRecord*>* shadowedB = nullptr)
{
    const DomainIndex b = buildDomainIndex(bDomains);
    DomainOverlapResult result;
    QSet<QString> seenHosts;
    auto addExample = [&](const QString& host, const PatternRecord& p, const PatternRecord& q,
                          const QList<PatternRecord>& all) {
        if (shadowedB)
            shadowedB->insert(&q);
        if (seenHosts.contains(host) || result.examples.size() >= 5)
            return;
        seenHosts.insert(host);
        const auto winner = winnerDomain(all, host);
        ConflictExample example;
        example.address = host;
        example.winnerRuleId = winner.has_value() ? winner->ruleId : QString();
        example.winnerTarget = winner.has_value() ? winner->target : Target::direct();
        example.aSource = p.source;
        example.bSource = q.source;
        result.examples.append(example);
    };

    auto exactRecord = [](const QHash<QString, QList<const PatternRecord*>>& map,
                          const QString& domain) -> const PatternRecord* {
        const auto it = map.constFind(domain);
        return it == map.constEnd() || it.value().isEmpty() ? nullptr : it.value().first();
    };
    auto suffixRecord = [](const QHash<QString, QList<const PatternRecord*>>& map,
                           const QString& domain) -> const PatternRecord* {
        const auto it = map.constFind(domain);
        return it == map.constEnd() || it.value().isEmpty() ? nullptr : it.value().first();
    };

    for (const PatternRecord& p : aDomains) {
        const QStringList ancestors = domainAncestors(p.domain);
        if (p.exact) {
            // Exact A overlaps exact B only on equality, and suffix B when B is
            // equal to or an ancestor of A.
            if (b.exact.contains(p.domain)) {
                if (const PatternRecord* q = exactRecord(b.exactByAncestor, p.domain)) {
                    ++result.count;
                    addExample(p.domain, p, *q, allRecords);
                }
            }
            for (int i = 1; i < ancestors.size(); ++i) {
                if (b.suffix.contains(ancestors.at(i))) {
                    if (const PatternRecord* q = suffixRecord(b.suffixByAncestor, ancestors.at(i))) {
                        ++result.count;
                        addExample(p.domain, p, *q, allRecords);
                    }
                }
            }
        } else {
            // Suffix A overlaps exact B domains beneath A (including A itself).
            if (const auto it = b.exactByAncestor.constFind(p.domain);
                it != b.exactByAncestor.constEnd()) {
                for (const PatternRecord* q : it.value()) {
                    ++result.count;
                    addExample(q->domain, p, *q, allRecords);
                }
            }
            // Suffix A and suffix B overlap when B is beneath/equal to A ...
            if (const auto it = b.suffixByAncestor.constFind(p.domain);
                it != b.suffixByAncestor.constEnd()) {
                for (const PatternRecord* q : it.value()) {
                    ++result.count;
                    addExample(q->domain, p, *q, allRecords);
                }
            }
            // ... or when B is a strict ancestor of A (never just a shared TLD).
            for (int i = 1; i < ancestors.size(); ++i) {
                if (b.suffix.contains(ancestors.at(i))) {
                    if (const PatternRecord* q = suffixRecord(b.suffixByAncestor, ancestors.at(i))) {
                        ++result.count;
                        addExample(p.domain, p, *q, allRecords);
                    }
                }
            }
        }
    }
    return result;
}

struct RulePatterns {
    QString ruleId;
    Target target;
    QList<PatternRecord> domains;
    QList<PatternRecord> ips;
};

QMap<int, RulePatterns> uniqueRulePatterns(const QList<PatternRecord>& records)
{
    QMap<int, RulePatterns> result;
    for (const PatternRecord& record : records) {
        RulePatterns& bucket = result[record.ruleIndex];
        bucket.ruleId = record.ruleId;
        bucket.target = record.target;
        if (record.kind == PatternRecord::Kind::Domain) {
            const QString key = record.domain + (record.exact ? QStringLiteral("|1")
                                                               : QStringLiteral("|0"));
            bool seen = false;
            for (const PatternRecord& existing : bucket.domains) {
                if (existing.domain + (existing.exact ? QStringLiteral("|1")
                                                       : QStringLiteral("|0"))
                    == key) {
                    seen = true;
                    break;
                }
            }
            if (!seen)
                bucket.domains.append(record);
        } else {
            bool seen = false;
            for (const PatternRecord& existing : bucket.ips) {
                if (existing.cidr == record.cidr) {
                    seen = true;
                    break;
                }
            }
            if (!seen)
                bucket.ips.append(record);
        }
    }
    return result;
}

} // namespace

Target validateTarget(const QJsonValue& value, const QString& where)
{
    return Target::fromJson(value, where);
}

Addresses normalizeAddresses(const QJsonValue& value, const QString& where,
                             const QSet<QString>* knownLists)
{
    if (!value.isObject())
        throw RuleModelError(QStringLiteral("%1: addresses must be an object").arg(where));
    const QJsonObject object = value.toObject();
    const QString extra = unexpectedKeys(
        keySet(object), {QStringLiteral("domains"), QStringLiteral("readyLists"),
                         QStringLiteral("ipCidrs")});
    if (!extra.isEmpty())
        throw RuleModelError(
            QStringLiteral("%1: unexpected addresses keys: %2").arg(where, extra));

    Addresses result;
    const QJsonArray domains = arrayOrEmpty(object, QStringLiteral("domains"), where);
    for (const QJsonValue& raw : domains) {
        if (!raw.isString())
            throw RuleModelError(QStringLiteral("%1: domain entries must be strings").arg(where));
        const QString domain = normalizeDomain(raw.toString());
        if (!result.domains.contains(domain))
            result.domains.append(domain);
    }

    const QJsonArray lists = arrayOrEmpty(object, QStringLiteral("readyLists"), where);
    for (const QJsonValue& raw : lists) {
        if (!raw.isString() || !isValidId(raw.toString()))
            throw RuleModelError(
                QStringLiteral("%1: invalid ready list id '%2'").arg(where, raw.toString()));
        const QString id = raw.toString();
        if (knownLists && !knownLists->contains(id))
            throw RuleModelError(
                QStringLiteral("%1: unknown ready list '%2'").arg(where, id));
        if (!result.readyLists.contains(id))
            result.readyLists.append(id);
    }

    const QJsonArray cidrs = arrayOrEmpty(object, QStringLiteral("ipCidrs"), where);
    for (const QJsonValue& raw : cidrs) {
        if (!raw.isString() || raw.toString().trimmed().isEmpty())
            throw RuleModelError(QStringLiteral("%1: invalid CIDR").arg(where));
        const auto network = IpAddress::parseCidr(raw.toString());
        if (!network.has_value())
            throw RuleModelError(
                QStringLiteral("%1: invalid IP/CIDR '%2'").arg(where, raw.toString()));
        const QString canonical = network->toCidr();
        if (!result.ipCidrs.contains(canonical))
            result.ipCidrs.append(canonical);
    }
    return result;
}

RoutingProfile validateProfile(const QJsonValue& value, const QSet<QString>& knownLists)
{
    if (!value.isObject())
        throw RuleModelError(QStringLiteral("profile must be an object"));
    const QJsonObject object = value.toObject();
    const QString extra = unexpectedKeys(
        keySet(object),
        {QStringLiteral("schema"), QStringLiteral("id"), QStringLiteral("name"),
         QStringLiteral("description"), QStringLiteral("enabled"),
         QStringLiteral("defaultTarget"), QStringLiteral("connectionSlots"),
         QStringLiteral("rules")});
    if (!extra.isEmpty())
        throw RuleModelError(QStringLiteral("unexpected profile keys: %1").arg(extra));
    if (object.value(QStringLiteral("schema")).toString()
        != QStringLiteral("vpnopenwrt/routing-profile@1"))
        throw RuleModelError(QStringLiteral("schema must be 'vpnopenwrt/routing-profile@1'"));

    RoutingProfile profile;
    profile.id = object.value(QStringLiteral("id")).toString();
    if (!isValidId(profile.id))
        throw RuleModelError(QStringLiteral("invalid profile id '%1'").arg(profile.id));
    profile.name = LocalizedName::fromJson(object.value(QStringLiteral("name")),
                                           QStringLiteral("profile.name"));
    if (object.contains(QStringLiteral("description")))
        profile.description = LocalizedName::fromJson(object.value(QStringLiteral("description")),
                                                      QStringLiteral("profile.description"));
    if (object.contains(QStringLiteral("enabled"))) {
        const QJsonValue enabled = object.value(QStringLiteral("enabled"));
        if (!enabled.isBool())
            throw RuleModelError(QStringLiteral("profile.enabled must be a boolean"));
        profile.enabled = enabled.toBool();
    }
    profile.defaultTarget = validateTarget(object.value(QStringLiteral("defaultTarget")),
                                           QStringLiteral("profile.defaultTarget"));

    const QJsonArray slotArray = arrayOrEmpty(object, QStringLiteral("connectionSlots"), QStringLiteral("profile"));
    QSet<QString> slotRefs;
    for (int i = 0; i < slotArray.size(); ++i) {
        const QString where = QStringLiteral("connectionSlots[%1]").arg(i);
        if (!slotArray.at(i).isObject())
            throw RuleModelError(QStringLiteral("%1: connection slot must be an object").arg(where));
        const QJsonObject slotObject = slotArray.at(i).toObject();
        const QString extraSlot = unexpectedKeys(
            keySet(slotObject),
            {QStringLiteral("ref"), QStringLiteral("label"), QStringLiteral("suggestedType"),
             QStringLiteral("hint"), QStringLiteral("note")});
        if (!extraSlot.isEmpty())
            throw RuleModelError(
                QStringLiteral("%1: unexpected slot keys: %2").arg(where, extraSlot));
        const QString ref = slotObject.value(QStringLiteral("ref")).toString();
        if (!isValidId(ref))
            throw RuleModelError(QStringLiteral("%1: slot ref is missing or invalid").arg(where));
        if (slotRefs.contains(ref))
            throw RuleModelError(QStringLiteral("duplicate connection slot '%1'").arg(ref));
        slotRefs.insert(ref);

        ConnectionSlot slot;
        slot.ref = ref;
        if (slotObject.contains(QStringLiteral("label")))
            slot.label = LocalizedName::fromJson(slotObject.value(QStringLiteral("label")),
                                                 where + QStringLiteral(".label"));
        QString hint = slotObject.value(QStringLiteral("suggestedType")).toString();
        if (hint.isEmpty())
            hint = slotObject.value(QStringLiteral("hint")).toString();
        if (!hint.isEmpty()) {
            if (!isValidId(hint))
                throw RuleModelError(QStringLiteral("%1: invalid suggestedType '%2'").arg(where, hint));
            slot.suggestedType = hint;
        }
        if (slotObject.contains(QStringLiteral("note"))) {
            const QJsonValue note = slotObject.value(QStringLiteral("note"));
            if (!note.isString())
                throw RuleModelError(QStringLiteral("%1: note must be a string").arg(where));
            slot.note = note.toString();
        }
        profile.connectionSlots.append(slot);
    }

    const QJsonArray rules = arrayOrEmpty(object, QStringLiteral("rules"), QStringLiteral("profile"));
    QSet<QString> ruleIds;
    for (int i = 0; i < rules.size(); ++i) {
        const QString where = QStringLiteral("rules[%1]").arg(i);
        if (!rules.at(i).isObject())
            throw RuleModelError(QStringLiteral("%1: rule must be an object").arg(where));
        const QJsonObject ruleObject = rules.at(i).toObject();
        const QString extraRule = unexpectedKeys(
            keySet(ruleObject),
            {QStringLiteral("id"), QStringLiteral("name"), QStringLiteral("enabled"),
             QStringLiteral("target"), QStringLiteral("addresses")});
        if (!extraRule.isEmpty())
            throw RuleModelError(
                QStringLiteral("%1: unexpected rule keys: %2").arg(where, extraRule));

        Rule rule;
        rule.id = ruleObject.value(QStringLiteral("id")).toString();
        if (!isValidId(rule.id))
            throw RuleModelError(QStringLiteral("%1: invalid rule id '%2'").arg(where, rule.id));
        if (ruleIds.contains(rule.id))
            throw RuleModelError(QStringLiteral("%1: duplicate rule id '%2'").arg(where, rule.id));
        ruleIds.insert(rule.id);
        rule.name = LocalizedName::fromJson(ruleObject.value(QStringLiteral("name")),
                                            where + QStringLiteral(".name"));
        const QJsonValue enabled = ruleObject.value(QStringLiteral("enabled"));
        if (!enabled.isBool())
            throw RuleModelError(QStringLiteral("%1: enabled must be a boolean").arg(where));
        rule.enabled = enabled.toBool();
        rule.target = validateTarget(ruleObject.value(QStringLiteral("target")), where);
        if (rule.target.kind == TargetKind::Connection
            && !slotRefs.contains(rule.target.connectionRef))
            throw RuleModelError(
                QStringLiteral("%1: connectionRef '%2' is not declared in connectionSlots")
                    .arg(where, rule.target.connectionRef));
        rule.addresses = normalizeAddresses(ruleObject.value(QStringLiteral("addresses")), where,
                                            &knownLists);
        if (rule.enabled && rule.addresses.isEmpty())
            throw RuleModelError(QStringLiteral("%1: enabled rule has no addresses").arg(where));
        profile.rules.append(rule);
    }

    return profile;
}

RoutingProfile profileFromJson(const QJsonObject& object, const QSet<QString>& knownLists)
{
    return validateProfile(QJsonValue(object), knownLists);
}

QJsonObject profileToJson(const RoutingProfile& profile)
{
    return profile.toJson();
}

QHash<QString, QStringList> normalizeFixture(const QJsonObject& fixture)
{
    const QJsonValue listsValue = fixture.value(QStringLiteral("lists"));
    if (!listsValue.isObject())
        throw RuleModelError(QStringLiteral("fixture must have a 'lists' object"));
    const QJsonObject lists = listsValue.toObject();
    QHash<QString, QStringList> result;
    for (auto it = lists.begin(); it != lists.end(); ++it) {
        if (!isValidId(it.key()))
            throw RuleModelError(QStringLiteral("invalid fixture list id '%1'").arg(it.key()));
        if (!it.value().isArray())
            throw RuleModelError(QStringLiteral("fixture list '%1' must be an array").arg(it.key()));
        QStringList patterns;
        for (const QJsonValue& entry : it.value().toArray()) {
            if (!entry.isString())
                throw RuleModelError(
                    QStringLiteral("fixture list '%1': entries must be strings").arg(it.key()));
            const QString raw = entry.toString();
            const bool exact = raw.startsWith(QLatin1Char('='));
            const QString domain = normalizeDomain(exact ? raw.mid(1) : raw);
            const QString value = (exact ? QStringLiteral("=") : QString()) + domain;
            if (!patterns.contains(value))
                patterns.append(value);
        }
        result.insert(it.key(), patterns);
    }
    return result;
}

ParsedAddress parseAddressInput(const QString& value)
{
    const QString text = value.trimmed();
    if (text.isEmpty())
        throw RuleModelError(QStringLiteral("address is empty"));

    if (const auto ip = IpAddress::parse(text)) {
        ParsedAddress result;
        result.kind = ParsedAddress::Kind::Ip;
        result.ip = *ip;
        return result;
    }

    QString candidate = text;
    if (candidate.contains(QStringLiteral("://"))) {
        const QUrl url(candidate);
        if (!url.isValid() || url.host().isEmpty())
            throw RuleModelError(QStringLiteral("URL has no host: %1").arg(value));
        candidate = url.host();
    } else {
        int cut = candidate.size();
        for (const QChar ch : {QLatin1Char('/'), QLatin1Char('?'), QLatin1Char('#')}) {
            const int index = candidate.indexOf(ch);
            if (index >= 0)
                cut = std::min(cut, index);
        }
        candidate = candidate.left(cut);
        if (candidate.startsWith(QLatin1Char('['))) {
            const int end = candidate.indexOf(QLatin1Char(']'));
            if (end < 0)
                throw RuleModelError(QStringLiteral("invalid bracketed address: %1").arg(value));
            candidate = candidate.mid(1, end - 1);
        } else if (candidate.count(QLatin1Char(':')) == 1) {
            candidate = candidate.left(candidate.lastIndexOf(QLatin1Char(':')));
        }
    }

    if (const auto ip = IpAddress::parse(candidate)) {
        ParsedAddress result;
        result.kind = ParsedAddress::Kind::Ip;
        result.ip = *ip;
        return result;
    }

    ParsedAddress result;
    result.kind = ParsedAddress::Kind::Domain;
    result.domain = normalizeDomain(candidate);
    return result;
}

CheckResult checkAddress(const RoutingProfile& profile, const QString& value,
                         const QHash<QString, QStringList>& lists, const QString& resolvedIp)
{
    const QList<PatternRecord> records = buildRecords(profile, lists);
    const ParsedAddress parsed = parseAddressInput(value);
    const Target fallback = profile.defaultTarget;

    auto makeResult = [&](const QString& stage, const std::optional<PatternRecord>& winner,
                          const QString& normalized, const QString& reason) {
        CheckResult result;
        result.input = value;
        result.normalized = normalized;
        result.stage = stage;
        result.ruleId = winner.has_value() ? winner->ruleId : QString();
        result.target = winner.has_value() ? winner->target : fallback;
        result.reason = reason;
        return result;
    };

    if (parsed.kind == ParsedAddress::Kind::Domain) {
        const auto winner = winnerDomain(records, parsed.domain);
        if (winner.has_value()) {
            const QString detail = winner->exact ? QStringLiteral("exact") : QStringLiteral("suffix");
            return makeResult(QStringLiteral("domain"), winner, parsed.domain,
                              QStringLiteral("domain %1 %2 matched rule %3 from %4")
                                  .arg(detail, winner->domain, winner->ruleId, winner->source));
        }
        if (!resolvedIp.trimmed().isEmpty()) {
            const auto ip = IpAddress::parse(resolvedIp);
            if (!ip.has_value())
                throw RuleModelError(
                    QStringLiteral("resolvedIp is not an IP address: %1").arg(resolvedIp));
            const auto ipWinner = winnerIp(records, *ip);
            if (ipWinner.has_value()) {
                return makeResult(
                    QStringLiteral("ip"), ipWinner, parsed.domain,
                    QStringLiteral("no domain rule; resolved IP %1 matched %2 in rule %3")
                        .arg(ip->toString(), ipWinner->cidr, ipWinner->ruleId));
            }
            return makeResult(
                QStringLiteral("fallback"), std::nullopt, parsed.domain,
                QStringLiteral("no domain rule and resolved IP %1 matched no IP rule")
                    .arg(ip->toString()));
        }
        bool hasIpRules = false;
        for (const PatternRecord& record : records) {
            if (record.kind == PatternRecord::Kind::Ip) {
                hasIpRules = true;
                break;
            }
        }
        QString reason = QStringLiteral("no enabled domain rule matched; fallback rule applies");
        if (hasIpRules)
            reason += QStringLiteral(" (IP rules may still match after DNS resolution)");
        return makeResult(QStringLiteral("fallback"), std::nullopt, parsed.domain, reason);
    }

    const auto winner = winnerIp(records, parsed.ip);
    if (winner.has_value()) {
        return makeResult(QStringLiteral("ip"), winner, parsed.ip.toString(),
                          QStringLiteral("IP %1 matched %2 in rule %3")
                              .arg(parsed.ip.toString(), winner->cidr, winner->ruleId));
    }
    return makeResult(QStringLiteral("fallback"), std::nullopt, parsed.ip.toString(),
                      QStringLiteral("no enabled IP rule matched; fallback rule applies"));
}

CompiledRoute compileRoute(const RoutingProfile& profile,
                           const QHash<QString, QStringList>& lists)
{
    const QList<PatternRecord> records = buildRecords(profile, lists);

    QHash<QString, PatternRecord> domainWinners;
    for (const PatternRecord& record : records) {
        if (record.kind != PatternRecord::Kind::Domain)
            continue;
        const QString key = record.domain + (record.exact ? QStringLiteral("|1")
                                                           : QStringLiteral("|0"));
        const auto current = domainWinners.find(key);
        if (current == domainWinners.end() || domainBetter(record, *current))
            domainWinners.insert(key, record);
    }

    using DomainTierMap = std::map<std::pair<int, int>, QMap<QString, QStringList>,
                                   std::greater<std::pair<int, int>>>;
    DomainTierMap domainTiers;
    for (const PatternRecord& record : domainWinners) {
        domainTiers[{record.labels, record.exact ? 1 : 0}][record.target.key()].append(record.domain);
    }

    CompiledRoute compiled;
    compiled.finalTarget = profile.defaultTarget;
    for (auto it = domainTiers.begin(); it != domainTiers.end(); ++it) {
        CompiledDomainTier tier;
        tier.labels = it->first.first;
        tier.exact = it->first.second != 0;
        for (auto groupIt = it->second.begin(); groupIt != it->second.end(); ++groupIt) {
            CompiledDomainGroup group;
            const QStringList& domains = groupIt.value();
            if (!domains.isEmpty()) {
                // target key -> target from any winner in this group
                for (const PatternRecord& record : domainWinners) {
                    if (record.target.key() == groupIt.key() && record.labels == tier.labels
                        && record.exact == tier.exact) {
                        group.target = record.target;
                        break;
                    }
                }
                group.domains = domains;
                tier.groups.append(group);
            }
        }
        compiled.domainTiers.append(tier);
    }

    QHash<QString, PatternRecord> ipWinners;
    for (const PatternRecord& record : records) {
        if (record.kind != PatternRecord::Kind::Ip)
            continue;
        const QString key = QString::number(record.version) + QStringLiteral("|") + record.cidr;
        const auto current = ipWinners.find(key);
        if (current == ipWinners.end() || ipBetter(record, *current))
            ipWinners.insert(key, record);
    }

    using IpTierMap = std::map<int, QMap<QString, QStringList>, std::greater<int>>;
    IpTierMap ipTiers;
    for (const PatternRecord& record : ipWinners)
        ipTiers[record.prefixlen][record.target.key()].append(record.cidr);

    for (auto it = ipTiers.begin(); it != ipTiers.end(); ++it) {
        CompiledIpTier tier;
        tier.prefixlen = it->first;
        for (auto groupIt = it->second.begin(); groupIt != it->second.end(); ++groupIt) {
            CompiledIpGroup group;
            for (const PatternRecord& record : ipWinners) {
                if (record.target.key() == groupIt.key() && record.prefixlen == tier.prefixlen) {
                    group.target = record.target;
                    break;
                }
            }
            group.cidrs = groupIt.value();
            tier.groups.append(group);
        }
        compiled.ipTiers.append(tier);
    }

    return compiled;
}

Target lookupCompiled(const CompiledRoute& compiled, const QString& value)
{
    const ParsedAddress parsed = parseAddressInput(value);
    if (parsed.kind == ParsedAddress::Kind::Domain) {
        for (const CompiledDomainTier& tier : compiled.domainTiers) {
            for (const CompiledDomainGroup& group : tier.groups) {
                for (const QString& domain : group.domains) {
                    const bool matched = tier.exact
                        ? parsed.domain == domain
                        : (parsed.domain == domain
                           || parsed.domain.endsWith(QLatin1Char('.') + domain));
                    if (matched)
                        return group.target;
                }
            }
        }
    } else {
        for (const CompiledIpTier& tier : compiled.ipTiers) {
            for (const CompiledIpGroup& group : tier.groups) {
                for (const QString& cidr : group.cidrs) {
                    const auto network = IpAddress::parseCidr(cidr);
                    if (network.has_value() && network->version == parsed.ip.version
                        && network->contains(parsed.ip))
                        return group.target;
                }
            }
        }
    }
    return compiled.finalTarget;
}

QList<Conflict> findConflicts(const RoutingProfile& profile,
                              const QHash<QString, QStringList>& lists)
{
    const QList<PatternRecord> records = buildRecords(profile, lists);
    const QMap<int, RulePatterns> byRule = uniqueRulePatterns(records);
    const QList<int> indexes = byRule.keys();
    QList<Conflict> conflicts;

    for (int posA = 0; posA < indexes.size(); ++posA) {
        const int indexA = indexes.at(posA);
        const RulePatterns& a = byRule[indexA];
        for (int posB = posA + 1; posB < indexes.size(); ++posB) {
            const int indexB = indexes.at(posB);
            const RulePatterns& b = byRule[indexB];
            if (a.target == b.target)
                continue;

            const DomainOverlapResult domainOverlapResult =
                findDomainOverlaps(a.domains, b.domains, records);
            if (domainOverlapResult.count > 0) {
                Conflict conflict;
                conflict.ruleAId = a.ruleId;
                conflict.ruleAIndex = indexA;
                conflict.ruleBId = b.ruleId;
                conflict.ruleBIndex = indexB;
                conflict.kind = QStringLiteral("domain");
                conflict.overlapCount = domainOverlapResult.count;
                conflict.examples = domainOverlapResult.examples;
                conflicts.append(conflict);
            }

            int ipCount = 0;
            QList<ConflictExample> ipExamples;
            QSet<QString> seenIps;
            for (const PatternRecord& p : a.ips) {
                for (const PatternRecord& q : b.ips) {
                    if (p.version != q.version || !p.network.overlaps(q.network))
                        continue;
                    ++ipCount;
                    const PatternRecord& sampleNet = p.prefixlen >= q.prefixlen ? p : q;
                    IpAddress sample = sampleNet.network;
                    sample.prefix = sample.maxPrefix();
                    const QString sampleText = sample.toString();
                    if (!seenIps.contains(sampleText) && ipExamples.size() < 5) {
                        seenIps.insert(sampleText);
                        const auto winner = winnerIp(records, sample);
                        ConflictExample example;
                        example.address = sampleText;
                        example.winnerRuleId = winner.has_value() ? winner->ruleId : QString();
                        example.winnerTarget = winner.has_value() ? winner->target : Target::direct();
                        ipExamples.append(example);
                    }
                }
            }
            if (ipCount > 0) {
                Conflict conflict;
                conflict.ruleAId = a.ruleId;
                conflict.ruleAIndex = indexA;
                conflict.ruleBId = b.ruleId;
                conflict.ruleBIndex = indexB;
                conflict.kind = QStringLiteral("ip");
                conflict.overlapCount = ipCount;
                conflict.examples = ipExamples;
                conflicts.append(conflict);
            }
        }
    }

    std::sort(conflicts.begin(), conflicts.end(), [](const Conflict& a, const Conflict& b) {
        if (a.ruleAIndex != b.ruleAIndex)
            return a.ruleAIndex < b.ruleAIndex;
        if (a.ruleBIndex != b.ruleBIndex)
            return a.ruleBIndex < b.ruleBIndex;
        return a.kind < b.kind;
    });
    return conflicts;
}

int resolveRuleConflicts(RoutingProfile& profile, const QHash<QString, QStringList>& lists)
{
    const QList<PatternRecord> records = buildRecords(profile, lists);
    const QMap<int, RulePatterns> byRule = uniqueRulePatterns(records);
    const QList<int> indexes = byRule.keys();

    // Collect the lower-rule patterns that are shadowed by any higher rule with
    // a different target. Higher rules are never modified.
    QHash<int, QSet<QString>> removeExplicitDomains;
    QHash<int, QSet<QString>> removeListEntries;
    QHash<int, QSet<QString>> removeCidrs;
    int removed = 0;

    for (int posA = 0; posA < indexes.size(); ++posA) {
        const int indexA = indexes.at(posA);
        const RulePatterns& a = byRule[indexA];
        for (int posB = posA + 1; posB < indexes.size(); ++posB) {
            const int indexB = indexes.at(posB);
            const RulePatterns& b = byRule[indexB];
            if (a.target == b.target)
                continue;
            QSet<const PatternRecord*> shadowed;
            findDomainOverlaps(a.domains, b.domains, records, &shadowed);
            for (const PatternRecord* qPtr : shadowed) {
                const PatternRecord& q = *qPtr;
                if (q.source == QStringLiteral("explicit")) {
                    removeExplicitDomains[indexB].insert(q.exact ? QStringLiteral("=") + q.domain : q.domain);
                } else if (q.source.startsWith(QStringLiteral("list:"))) {
                    const QString listId = q.source.mid(5);
                    removeListEntries[indexB].insert(listId + QLatin1Char('|')
                                                     + (q.exact ? QStringLiteral("=") + q.domain : q.domain));
                }
                ++removed;
            }
            for (const PatternRecord& p : a.ips) {
                for (const PatternRecord& q : b.ips) {
                    if (p.prefixlen > q.prefixlen || !p.network.overlaps(q.network))
                        continue;
                    removeCidrs[indexB].insert(q.cidr);
                    ++removed;
                }
            }
        }
    }

    for (int index = 0; index < profile.rules.size(); ++index) {
        Rule& rule = profile.rules[index];
        const QSet<QString>& explicitDomains = removeExplicitDomains.value(index);
        if (!explicitDomains.isEmpty()) {
            auto& domains = rule.addresses.domains;
            for (int i = domains.size() - 1; i >= 0; --i) {
                if (explicitDomains.contains(domains.at(i)))
                    domains.removeAt(i);
            }
        }
        const QSet<QString>& cidrs = removeCidrs.value(index);
        if (!cidrs.isEmpty()) {
            auto& ipCidrs = rule.addresses.ipCidrs;
            for (int i = ipCidrs.size() - 1; i >= 0; --i) {
                if (cidrs.contains(ipCidrs.at(i)))
                    ipCidrs.removeAt(i);
            }
        }
        const QSet<QString>& entries = removeListEntries.value(index);
        if (entries.isEmpty())
            continue;
        QSet<QString> affectedLists;
        QSet<QString> affectedEntries;
        for (const QString& key : entries) {
            const int bar = key.indexOf(QLatin1Char('|'));
            if (bar < 0)
                continue;
            affectedLists.insert(key.left(bar));
            affectedEntries.insert(key.mid(bar + 1));
        }
        for (const QString& listId : affectedLists) {
            const QStringList patterns = lists.value(listId);
            if (rule.target.kind == TargetKind::Direct) {
                // A direct rule has the same final effect as removing the whole
                // list from it; unique domains still go direct via final=direct.
                rule.addresses.readyLists.removeAll(listId);
                continue;
            }
            QSet<QString> unique = QSet<QString>(rule.addresses.domains.begin(),
                                                 rule.addresses.domains.end());
            for (const QString& raw : patterns) {
                const QString entry = raw.trimmed();
                if (!entry.isEmpty() && !affectedEntries.contains(entry))
                    unique.insert(entry);
            }
            rule.addresses.readyLists.removeAll(listId);
            rule.addresses.domains = QStringList(unique.begin(), unique.end());
        }
    }

    for (int i = profile.rules.size() - 1; i >= 0; --i) {
        if (profile.rules.at(i).addresses.isEmpty())
            profile.rules.removeAt(i);
    }
    return removed;
}

} // namespace vpn
