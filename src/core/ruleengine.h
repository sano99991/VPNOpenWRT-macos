#pragma once

#include "ipaddress.h"
#include "model.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

namespace vpn {

struct ParsedAddress {
    enum class Kind { Domain, Ip };
    Kind kind = Kind::Domain;
    QString domain;
    IpAddress ip;
};

struct CheckResult {
    QString input;
    QString normalized;
    QString stage; // domain | ip | fallback
    QString ruleId;
    Target target;
    QString reason;
};

struct CompiledDomainGroup {
    Target target;
    QStringList domains;
};

struct CompiledDomainTier {
    int labels = 0;
    bool exact = false;
    QList<CompiledDomainGroup> groups;
};

struct CompiledIpGroup {
    Target target;
    QStringList cidrs;
};

struct CompiledIpTier {
    int prefixlen = 0;
    QList<CompiledIpGroup> groups;
};

struct CompiledRoute {
    QList<CompiledDomainTier> domainTiers;
    QList<CompiledIpTier> ipTiers;
    Target finalTarget = Target::direct();
};

struct ConflictExample {
    QString address;
    QString winnerRuleId;
    Target winnerTarget;
    QString aSource;
    QString bSource;
};

struct Conflict {
    QString ruleAId;
    int ruleAIndex = 0;
    QString ruleBId;
    int ruleBIndex = 0;
    QString kind; // domain | ip
    int overlapCount = 0;
    QList<ConflictExample> examples;
};

Target validateTarget(const QJsonValue& value, const QString& where);
Addresses normalizeAddresses(const QJsonValue& value, const QString& where,
                             const QSet<QString>* knownLists = nullptr);
RoutingProfile validateProfile(const QJsonValue& value, const QSet<QString>& knownLists);
RoutingProfile profileFromJson(const QJsonObject& object, const QSet<QString>& knownLists);
QJsonObject profileToJson(const RoutingProfile& profile);

QHash<QString, QStringList> normalizeFixture(const QJsonObject& fixture);
ParsedAddress parseAddressInput(const QString& value);
CheckResult checkAddress(const RoutingProfile& profile, const QString& value,
                         const QHash<QString, QStringList>& lists,
                         const QString& resolvedIp = {});
CompiledRoute compileRoute(const RoutingProfile& profile,
                           const QHash<QString, QStringList>& lists);
Target lookupCompiled(const CompiledRoute& compiled, const QString& value);
QList<Conflict> findConflicts(const RoutingProfile& profile,
                              const QHash<QString, QStringList>& lists);
int resolveRuleConflicts(RoutingProfile& profile,
                         const QHash<QString, QStringList>& lists);

} // namespace vpn
