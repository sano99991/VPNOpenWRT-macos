#pragma once

#include "model.h"

#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>

namespace vpn {

QJsonObject makeRulesExport(const RoutingProfile& profile, const QString& appVersion);
RoutingProfile importRulesExport(const QJsonObject& object, const QSet<QString>& knownLists,
                                 const QString& newId = {});
QJsonObject profilesToJson(const QList<RoutingProfile>& profiles, const QString& activeProfileId);
QList<RoutingProfile> profilesFromJson(const QJsonObject& object, const QSet<QString>& knownLists,
                                       QString* activeProfileId, QString* error);

} // namespace vpn
