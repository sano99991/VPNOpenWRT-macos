#pragma once

#include "lists.h"
#include "model.h"

#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

namespace vpn {

struct GenerationOptions {
    QString tunInterfaceName = QStringLiteral("vpnopenwrt");
    QString tunAddressV4 = QStringLiteral("172.19.0.1/30");
    QString tunAddressV6 = QStringLiteral("fdfe:dcba:9876::1/126");
    QString localDnsTag = QStringLiteral("dns-local");
    QString remoteDnsAddress = QStringLiteral("1.1.1.1");
    QString clashListen = QStringLiteral("127.0.0.1");
    int clashPort = 9090;
    QString clashSecret;
    bool enableClashApi = true;
    bool addSniffRule = true;
    bool blockIpv6 = true;
};

struct GenerationResult {
    QJsonObject config;
    QStringList warnings;
    QStringList errors;
    QHash<QString, QString> selectorDefaults; // slot ref -> default member tag
    QSet<QString> usableSlots;

    bool ok() const { return errors.isEmpty(); }
};

// Builds a complete sing-box configuration. All state changes of connections
// are represented by selector defaults; at runtime the UI/service switches the
// selector through the Clash API instead of regenerating the config.
GenerationResult buildSingBoxConfig(const RoutingProfile& profile,
                                    const QList<Connection>& connections,
                                    const QHash<QString, QString>& slotBindings,
                                    const QHash<QString, QJsonObject>& connectionSecrets,
                                    const MaterializedLists& lists,
                                    const AppSettings& settings,
                                    const GenerationOptions& options = {});

QString connectionTag(const QString& connectionId);
bool buildConnectionOutbound(const Connection& connection, const QJsonObject& secrets,
                             bool blockIpv6, QJsonObject* object, QString* error);
QString slotTag(const QString& slotRef);

} // namespace vpn
