#include "profileio.h"

#include "domain.h"
#include "errors.h"
#include "ruleengine.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonValue>
#include <QRegularExpression>
#include <QSet>
#include <QUuid>

namespace vpn {
namespace {

QString newProfileId(const LocalizedName& name)
{
    QString base = name.en.toLower();
    base.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
    base = base.left(32).trimmed();
    while (base.startsWith(QLatin1Char('-')))
        base.remove(0, 1);
    while (base.endsWith(QLatin1Char('-')))
        base.chop(1);
    if (base.isEmpty())
        base = QStringLiteral("imported");
    const QString suffix = QUuid::createUuid().toString(QUuid::WithoutBraces).left(6);
    return base + QStringLiteral("-") + suffix;
}

QSet<QString> keysOf(const QJsonObject& object)
{
    QSet<QString> result;
    for (const QString& key : object.keys())
        result.insert(key);
    return result;
}

} // namespace

QJsonObject makeRulesExport(const RoutingProfile& profile, const QString& appVersion)
{
    QJsonArray slotArray;
    for (const ConnectionSlot& slot : profile.connectionSlots)
        slotArray.append(slot.toJson());
    QJsonArray rules;
    for (const Rule& rule : profile.rules)
        rules.append(rule.toJson());

    return {{QStringLiteral("schema"), QStringLiteral("vpnopenwrt/rules-export@1")},
            {QStringLiteral("exportedAt"),
             QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
            {QStringLiteral("generator"),
             QJsonObject{{QStringLiteral("name"), QStringLiteral("VPNOpenWRT")},
                         {QStringLiteral("version"), appVersion}}},
            {QStringLiteral("profileName"), profile.name.toJson()},
            {QStringLiteral("containsSecrets"), false},
            {QStringLiteral("connectionSlots"), slotArray},
            {QStringLiteral("defaultTarget"), profile.defaultTarget.toJson()},
            {QStringLiteral("rules"), rules}};
}

RoutingProfile importRulesExport(const QJsonObject& object, const QSet<QString>& knownLists,
                                 const QString& newId)
{
    const QSet<QString> allowed = {
        QStringLiteral("schema"), QStringLiteral("exportedAt"), QStringLiteral("generator"),
        QStringLiteral("profileName"), QStringLiteral("containsSecrets"),
        QStringLiteral("connectionSlots"), QStringLiteral("defaultTarget"), QStringLiteral("rules")};
    for (const QString& key : keysOf(object)) {
        if (!allowed.contains(key))
            throw RuleModelError(QStringLiteral("rules export: unexpected key '%1'").arg(key));
    }
    if (object.value(QStringLiteral("schema")).toString()
        != QStringLiteral("vpnopenwrt/rules-export@1"))
        throw RuleModelError(
            QStringLiteral("rules export: unsupported schema (expected vpnopenwrt/rules-export@1)"));
    if (object.value(QStringLiteral("containsSecrets")).toBool(true))
        throw RuleModelError(QStringLiteral("rules export: containsSecrets must be false"));

    const LocalizedName name = LocalizedName::fromJson(object.value(QStringLiteral("profileName")),
                                                       QStringLiteral("rules export profileName"));
    const Target defaultTarget = Target::fromJson(object.value(QStringLiteral("defaultTarget")),
                                                  QStringLiteral("rules export defaultTarget"));
    if (defaultTarget.kind != TargetKind::Direct)
        throw RuleModelError(
            QStringLiteral("rules export: defaultTarget must be direct in policy version 1"));

    QJsonObject profile;
    profile.insert(QStringLiteral("schema"), QStringLiteral("vpnopenwrt/routing-profile@1"));
    profile.insert(QStringLiteral("id"), newId.isEmpty() ? newProfileId(name) : newId);
    profile.insert(QStringLiteral("name"), name.toJson());
    profile.insert(QStringLiteral("enabled"), true);
    profile.insert(QStringLiteral("defaultTarget"), defaultTarget.toJson());
    profile.insert(QStringLiteral("connectionSlots"),
                   object.value(QStringLiteral("connectionSlots")));
    profile.insert(QStringLiteral("rules"), object.value(QStringLiteral("rules")));
    return validateProfile(QJsonValue(profile), knownLists);
}

QJsonObject profilesToJson(const QList<RoutingProfile>& profiles, const QString& activeProfileId)
{
    QJsonArray array;
    for (const RoutingProfile& profile : profiles)
        array.append(profile.toJson());
    return {{QStringLiteral("schema"), QStringLiteral("vpnopenwrt/profiles@1")},
            {QStringLiteral("activeProfile"), activeProfileId},
            {QStringLiteral("profiles"), array}};
}

QList<RoutingProfile> profilesFromJson(const QJsonObject& object, const QSet<QString>& knownLists,
                                       QString* activeProfileId, QString* error)
{
    QList<RoutingProfile> result;
    try {
        if (object.value(QStringLiteral("schema")).toString()
            != QStringLiteral("vpnopenwrt/profiles@1"))
            throw RuleModelError(QStringLiteral("profiles: unsupported schema"));
        const QJsonValue profilesValue = object.value(QStringLiteral("profiles"));
        if (!profilesValue.isArray())
            throw RuleModelError(QStringLiteral("profiles: 'profiles' must be an array"));
        QSet<QString> ids;
        for (const QJsonValue& value : profilesValue.toArray()) {
            RoutingProfile profile = validateProfile(value, knownLists);
            if (ids.contains(profile.id))
                throw RuleModelError(
                    QStringLiteral("profiles: duplicate profile id '%1'").arg(profile.id));
            ids.insert(profile.id);
            result.append(profile);
        }
        if (result.isEmpty())
            throw RuleModelError(QStringLiteral("profiles: at least one profile is required"));
        QString active = object.value(QStringLiteral("activeProfile")).toString();
        if (!ids.contains(active))
            active = result.first().id;
        if (activeProfileId)
            *activeProfileId = active;
        return result;
    } catch (const RuleModelError& exception) {
        if (error)
            *error = exception.message();
        return {};
    }
}

} // namespace vpn
