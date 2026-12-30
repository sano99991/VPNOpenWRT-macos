#pragma once

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>
#include <optional>

namespace vpn {

struct LocalizedName {
    QString ru;
    QString en;

    bool isEmpty() const { return ru.trimmed().isEmpty() && en.trimmed().isEmpty(); }
    QString display(const QString& language) const;
    QJsonObject toJson() const;
    static LocalizedName fromJson(const QJsonValue& value, const QString& where);
};

enum class TargetKind { Connection, Direct, Block };

struct Target {
    TargetKind kind = TargetKind::Direct;
    QString connectionRef;

    static Target direct() { return {TargetKind::Direct, {}}; }
    static Target block() { return {TargetKind::Block, {}}; }
    static Target connection(const QString& ref) { return {TargetKind::Connection, ref}; }

    QString key() const;
    QJsonObject toJson() const;
    static Target fromJson(const QJsonValue& value, const QString& where);

    bool operator==(const Target& other) const = default;
};

struct Addresses {
    QStringList domains;
    QStringList readyLists;
    QStringList ipCidrs;

    bool isEmpty() const
    {
        return domains.isEmpty() && readyLists.isEmpty() && ipCidrs.isEmpty();
    }
    QJsonObject toJson() const;
};

struct Rule {
    QString id;
    LocalizedName name;
    bool enabled = true;
    Target target;
    Addresses addresses;

    QJsonObject toJson() const;
};

struct ConnectionSlot {
    QString ref;
    std::optional<LocalizedName> label;
    QString suggestedType;
    QString note;

    QJsonObject toJson() const;
};

struct RoutingProfile {
    QString schema = QStringLiteral("vpnopenwrt/routing-profile@1");
    QString id;
    LocalizedName name;
    std::optional<LocalizedName> description;
    bool enabled = true;
    Target defaultTarget = Target::direct();
    QList<ConnectionSlot> connectionSlots;
    QList<Rule> rules;

    QJsonObject toJson() const;
    const ConnectionSlot* slot(const QString& ref) const;
};

enum class ConnectionType {
    WireGuard,
    AmneziaWG,
    OpenVPN,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2
};

QString connectionTypeId(ConnectionType type);
QString connectionTypeDisplay(ConnectionType type);
std::optional<ConnectionType> connectionTypeFromId(const QString& id);

struct Connection {
    QString id;
    QString name;
    ConnectionType type = ConnectionType::WireGuard;
    bool enabled = true;
    QString subscriptionId;
    QStringList tags;
    QJsonObject config;   // public parameters, never secrets
    QJsonObject secrets;  // encrypted at rest, never exported
    QStringList warnings;

    QString endpointSummary() const;
    QJsonObject toJson() const; // never includes secrets
    static Connection fromJson(const QJsonObject& object);
};

struct AppSettings {
    QString language = QStringLiteral("system");
    bool minimizeToTray = true;
    bool launchAtLogin = false;
    bool notifications = true;
    QString logLevel = QStringLiteral("warn");
    bool routingEnabled = false;
    QString ipv6Mode = QStringLiteral("block");
    QString tunStack = QStringLiteral("mixed");
    int tunMtu = 1500;
    bool privateRangesBypass = true;
    bool dnsHijack = false;
    QString activeProfileId = QStringLiteral("default");
    QString corePath;
    bool restoreActiveConnections = true;
    QStringList customSites;

    QJsonObject toJson() const;
    static AppSettings fromJson(const QJsonObject& object);
    void mergeDefaults(const QJsonObject& appDefaults, const QJsonObject& networkDefaults);
    QString resolvedLanguage() const;
};

QString formatTarget(const Target& target, const RoutingProfile* profile,
                     const QString& language);
QString formatAddressesSummary(const Addresses& addresses, int maxItems = 2);

} // namespace vpn
