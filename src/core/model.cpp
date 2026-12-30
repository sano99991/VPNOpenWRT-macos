#include "model.h"

#include "domain.h"
#include "errors.h"

#include <QJsonArray>
#include <QLocale>

namespace vpn {
namespace {

QStringList jsonStringList(const QJsonValue& value)
{
    QStringList result;
    for (const QJsonValue& item : value.toArray()) {
        if (item.isString())
            result.append(item.toString());
    }
    return result;
}

bool boolValue(const QJsonObject& object, const QString& key, bool fallback)
{
    const QJsonValue value = object.value(key);
    return value.isBool() ? value.toBool() : fallback;
}

QString stringValue(const QJsonObject& object, const QString& key, const QString& fallback)
{
    const QJsonValue value = object.value(key);
    return value.isString() ? value.toString() : fallback;
}

int intValue(const QJsonObject& object, const QString& key, int fallback)
{
    const QJsonValue value = object.value(key);
    return value.isDouble() ? value.toInt() : fallback;
}

} // namespace

QString LocalizedName::display(const QString& language) const
{
    if (language == QStringLiteral("ru") && !ru.trimmed().isEmpty())
        return ru;
    if (!en.trimmed().isEmpty())
        return en;
    return ru;
}

QJsonObject LocalizedName::toJson() const
{
    return {{QStringLiteral("ru"), ru}, {QStringLiteral("en"), en}};
}

LocalizedName LocalizedName::fromJson(const QJsonValue& value, const QString& where)
{
    if (!value.isObject())
        throw RuleModelError(QStringLiteral("%1: name must be an object with ru/en").arg(where));
    const QJsonObject object = value.toObject();
    for (const QString& key : object.keys()) {
        if (key != QStringLiteral("ru") && key != QStringLiteral("en"))
            throw RuleModelError(QStringLiteral("%1: unexpected name key '%2'").arg(where, key));
    }
    const QJsonValue ru = object.value(QStringLiteral("ru"));
    const QJsonValue en = object.value(QStringLiteral("en"));
    if (!ru.isString() || ru.toString().trimmed().isEmpty())
        throw RuleModelError(QStringLiteral("%1: name.ru must be a non-empty string").arg(where));
    if (!en.isString() || en.toString().trimmed().isEmpty())
        throw RuleModelError(QStringLiteral("%1: name.en must be a non-empty string").arg(where));
    return {ru.toString(), en.toString()};
}

QString Target::key() const
{
    switch (kind) {
    case TargetKind::Connection:
        return QStringLiteral("connection:") + connectionRef;
    case TargetKind::Block:
        return QStringLiteral("block");
    case TargetKind::Direct:
    default:
        return QStringLiteral("direct");
    }
}

QJsonObject Target::toJson() const
{
    if (kind == TargetKind::Connection) {
        return {{QStringLiteral("kind"), QStringLiteral("connection")},
                {QStringLiteral("connectionRef"), connectionRef}};
    }
    return {{QStringLiteral("kind"), kind == TargetKind::Block ? QStringLiteral("block")
                                                              : QStringLiteral("direct")}};
}

Target Target::fromJson(const QJsonValue& value, const QString& where)
{
    if (!value.isObject())
        throw RuleModelError(QStringLiteral("%1: target must be an object").arg(where));
    const QJsonObject object = value.toObject();
    const QString kind = object.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("connection")) {
        if (object.size() != 2 || !object.contains(QStringLiteral("connectionRef")))
            throw RuleModelError(
                QStringLiteral("%1: connection target needs connectionRef").arg(where));
        const QJsonValue ref = object.value(QStringLiteral("connectionRef"));
        if (!ref.isString())
            throw RuleModelError(
                QStringLiteral("%1: connection target needs connectionRef").arg(where));
        return Target::connection(normalizeConnectionRef(ref.toString()));
    }
    if (kind == QStringLiteral("direct") || kind == QStringLiteral("block")) {
        if (object.size() != 1)
            throw RuleModelError(
                QStringLiteral("%1: unexpected target keys").arg(where));
        return kind == QStringLiteral("block") ? Target::block() : Target::direct();
    }
    throw RuleModelError(
        QStringLiteral("%1: target.kind must be connection, direct or block").arg(where));
}

QJsonObject Addresses::toJson() const
{
    return {{QStringLiteral("domains"), QJsonArray::fromStringList(domains)},
            {QStringLiteral("readyLists"), QJsonArray::fromStringList(readyLists)},
            {QStringLiteral("ipCidrs"), QJsonArray::fromStringList(ipCidrs)}};
}

QJsonObject Rule::toJson() const
{
    return {{QStringLiteral("id"), id},
            {QStringLiteral("name"), name.toJson()},
            {QStringLiteral("enabled"), enabled},
            {QStringLiteral("target"), target.toJson()},
            {QStringLiteral("addresses"), addresses.toJson()}};
}

QJsonObject ConnectionSlot::toJson() const
{
    QJsonObject object {{QStringLiteral("ref"), ref}};
    if (label.has_value())
        object.insert(QStringLiteral("label"), label->toJson());
    if (!suggestedType.isEmpty())
        object.insert(QStringLiteral("suggestedType"), suggestedType);
    if (!note.isEmpty())
        object.insert(QStringLiteral("note"), note);
    return object;
}

QJsonObject RoutingProfile::toJson() const
{
    QJsonArray slotArray;
    for (const ConnectionSlot& slotValue : connectionSlots)
        slotArray.append(slotValue.toJson());
    QJsonArray ruleArray;
    for (const Rule& rule : rules)
        ruleArray.append(rule.toJson());

    QJsonObject object {{QStringLiteral("schema"), schema},
                        {QStringLiteral("id"), id},
                        {QStringLiteral("name"), name.toJson()},
                        {QStringLiteral("enabled"), enabled},
                        {QStringLiteral("defaultTarget"), defaultTarget.toJson()},
                        {QStringLiteral("connectionSlots"), slotArray},
                        {QStringLiteral("rules"), ruleArray}};
    if (description.has_value())
        object.insert(QStringLiteral("description"), description->toJson());
    return object;
}

const ConnectionSlot* RoutingProfile::slot(const QString& ref) const
{
    for (const ConnectionSlot& item : connectionSlots) {
        if (item.ref == ref)
            return &item;
    }
    return nullptr;
}

QString connectionTypeId(ConnectionType type)
{
    switch (type) {
    case ConnectionType::AmneziaWG:
        return QStringLiteral("amneziawg");
    case ConnectionType::OpenVPN:
        return QStringLiteral("openvpn");
    case ConnectionType::Vless:
        return QStringLiteral("vless");
    case ConnectionType::Vmess:
        return QStringLiteral("vmess");
    case ConnectionType::Trojan:
        return QStringLiteral("trojan");
    case ConnectionType::Shadowsocks:
        return QStringLiteral("shadowsocks");
    case ConnectionType::Hysteria2:
        return QStringLiteral("hysteria2");
    case ConnectionType::WireGuard:
    default:
        return QStringLiteral("wireguard");
    }
}

QString connectionTypeDisplay(ConnectionType type)
{
    switch (type) {
    case ConnectionType::AmneziaWG:
        return QStringLiteral("AmneziaWG");
    case ConnectionType::OpenVPN:
        return QStringLiteral("OpenVPN");
    case ConnectionType::Vless:
        return QStringLiteral("VLESS");
    case ConnectionType::Vmess:
        return QStringLiteral("VMess");
    case ConnectionType::Trojan:
        return QStringLiteral("Trojan");
    case ConnectionType::Shadowsocks:
        return QStringLiteral("Shadowsocks");
    case ConnectionType::Hysteria2:
        return QStringLiteral("Hysteria2");
    case ConnectionType::WireGuard:
    default:
        return QStringLiteral("WireGuard");
    }
}

std::optional<ConnectionType> connectionTypeFromId(const QString& id)
{
    if (id == QStringLiteral("wireguard"))
        return ConnectionType::WireGuard;
    if (id == QStringLiteral("amneziawg"))
        return ConnectionType::AmneziaWG;
    if (id == QStringLiteral("openvpn"))
        return ConnectionType::OpenVPN;
    if (id == QStringLiteral("vless"))
        return ConnectionType::Vless;
    if (id == QStringLiteral("vmess"))
        return ConnectionType::Vmess;
    if (id == QStringLiteral("trojan"))
        return ConnectionType::Trojan;
    if (id == QStringLiteral("shadowsocks") || id == QStringLiteral("ss"))
        return ConnectionType::Shadowsocks;
    if (id == QStringLiteral("hysteria2") || id == QStringLiteral("hy2"))
        return ConnectionType::Hysteria2;
    return std::nullopt;
}

QString Connection::endpointSummary() const
{
    switch (type) {
    case ConnectionType::WireGuard:
    case ConnectionType::AmneziaWG: {
        const QJsonArray peers = config.value(QStringLiteral("peers")).toArray();
        if (!peers.isEmpty()) {
            const QJsonObject peer = peers.first().toObject();
            const QString host = peer.value(QStringLiteral("endpoint")).toString();
            const int port = peer.value(QStringLiteral("port")).toInt();
            if (!host.isEmpty())
                return port > 0 ? QStringLiteral("%1:%2").arg(host).arg(port) : host;
        }
        break;
    }
    case ConnectionType::OpenVPN: {
        const QString server = config.value(QStringLiteral("server")).toString();
        const int port = config.value(QStringLiteral("port")).toInt(1194);
        const QString network = config.value(QStringLiteral("network")).toString(QStringLiteral("udp"));
        if (!server.isEmpty())
            return QStringLiteral("%1:%2/%3").arg(server).arg(port).arg(network);
        break;
    }
    default: {
        const QString server = config.value(QStringLiteral("server")).toString();
        const int port = config.value(QStringLiteral("port")).toInt();
        if (!server.isEmpty())
            return port > 0 ? QStringLiteral("%1:%2").arg(server).arg(port) : server;
        break;
    }
    }
    return name;
}

QJsonObject Connection::toJson() const
{
    QJsonObject object {{QStringLiteral("id"), id},
                        {QStringLiteral("name"), name},
                        {QStringLiteral("type"), connectionTypeId(type)},
                        {QStringLiteral("enabled"), enabled},
                        {QStringLiteral("config"), config}};
    if (!subscriptionId.isEmpty())
        object.insert(QStringLiteral("subscriptionId"), subscriptionId);
    if (!tags.isEmpty())
        object.insert(QStringLiteral("tags"), QJsonArray::fromStringList(tags));
    if (!warnings.isEmpty())
        object.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(warnings));
    return object;
}

Connection Connection::fromJson(const QJsonObject& object)
{
    Connection connection;
    connection.id = object.value(QStringLiteral("id")).toString();
    if (!isValidId(connection.id))
        throw RuleModelError(QStringLiteral("invalid connection id '%1'").arg(connection.id));
    connection.name = object.value(QStringLiteral("name")).toString();
    if (connection.name.trimmed().isEmpty())
        connection.name = connection.id;
    const QString typeId = object.value(QStringLiteral("type")).toString();
    const auto type = connectionTypeFromId(typeId);
    if (!type.has_value())
        throw RuleModelError(QStringLiteral("unsupported connection type '%1'").arg(typeId));
    connection.type = *type;
    connection.enabled = boolValue(object, QStringLiteral("enabled"), true);
    connection.subscriptionId = object.value(QStringLiteral("subscriptionId")).toString();
    connection.tags = jsonStringList(object.value(QStringLiteral("tags")));
    connection.warnings = jsonStringList(object.value(QStringLiteral("warnings")));
    connection.config = object.value(QStringLiteral("config")).toObject();
    return connection;
}

QJsonObject AppSettings::toJson() const
{
    return {{QStringLiteral("language"), language},
            {QStringLiteral("minimizeToTray"), minimizeToTray},
            {QStringLiteral("launchAtLogin"), launchAtLogin},
            {QStringLiteral("notifications"), notifications},
            {QStringLiteral("logLevel"), logLevel},
            {QStringLiteral("routingEnabled"), routingEnabled},
            {QStringLiteral("ipv6Mode"), ipv6Mode},
            {QStringLiteral("tunStack"), tunStack},
            {QStringLiteral("tunMtu"), tunMtu},
            {QStringLiteral("privateRangesBypass"), privateRangesBypass},
            {QStringLiteral("dnsHijack"), dnsHijack},
            {QStringLiteral("activeProfileId"), activeProfileId},
            {QStringLiteral("corePath"), corePath},
            {QStringLiteral("restoreActiveConnections"), restoreActiveConnections},
            {QStringLiteral("customSites"), QJsonArray::fromStringList(customSites)}};
}

AppSettings AppSettings::fromJson(const QJsonObject& object)
{
    AppSettings settings;
    settings.language = stringValue(object, QStringLiteral("language"), settings.language);
    if (settings.language != QStringLiteral("system") && settings.language != QStringLiteral("ru")
        && settings.language != QStringLiteral("en"))
        settings.language = QStringLiteral("system");
    settings.minimizeToTray = boolValue(object, QStringLiteral("minimizeToTray"), settings.minimizeToTray);
    settings.launchAtLogin = boolValue(object, QStringLiteral("launchAtLogin"), settings.launchAtLogin);
    settings.notifications = boolValue(object, QStringLiteral("notifications"), settings.notifications);
    settings.logLevel = stringValue(object, QStringLiteral("logLevel"), settings.logLevel);
    settings.routingEnabled = boolValue(object, QStringLiteral("routingEnabled"), false);
    settings.ipv6Mode = stringValue(object, QStringLiteral("ipv6Mode"), settings.ipv6Mode);
    if (settings.ipv6Mode != QStringLiteral("block") && settings.ipv6Mode != QStringLiteral("tunnel"))
        settings.ipv6Mode = QStringLiteral("block");
    settings.tunStack = stringValue(object, QStringLiteral("tunStack"), settings.tunStack);
    if (settings.tunStack != QStringLiteral("system") && settings.tunStack != QStringLiteral("gvisor")
        && settings.tunStack != QStringLiteral("mixed"))
        settings.tunStack = QStringLiteral("mixed");
    settings.tunMtu = intValue(object, QStringLiteral("tunMtu"), settings.tunMtu);
    if (settings.tunMtu < 576 || settings.tunMtu > 9000)
        settings.tunMtu = 1500;
    settings.privateRangesBypass = boolValue(object, QStringLiteral("privateRangesBypass"),
                                             settings.privateRangesBypass);
    settings.dnsHijack = boolValue(object, QStringLiteral("dnsHijack"), settings.dnsHijack);
    settings.activeProfileId = stringValue(object, QStringLiteral("activeProfileId"),
                                           settings.activeProfileId);
    settings.corePath = stringValue(object, QStringLiteral("corePath"), {});
    settings.restoreActiveConnections = boolValue(object, QStringLiteral("restoreActiveConnections"),
                                                  settings.restoreActiveConnections);
    const QJsonArray customSites = object.value(QStringLiteral("customSites")).toArray();
    for (const QJsonValue& value : customSites) {
        const QString domain = value.toString().trimmed().toLower();
        if (!domain.isEmpty() && !settings.customSites.contains(domain))
            settings.customSites.append(domain);
    }
    return settings;
}

void AppSettings::mergeDefaults(const QJsonObject& appDefaults, const QJsonObject& networkDefaults)
{
    const QJsonObject interface = appDefaults.value(QStringLiteral("interface")).toObject();
    const QJsonObject startup = appDefaults.value(QStringLiteral("startup")).toObject();
    const QJsonObject routing = appDefaults.value(QStringLiteral("routing")).toObject();
    const QJsonObject logging = appDefaults.value(QStringLiteral("logging")).toObject();
    const QJsonObject tun = networkDefaults.value(QStringLiteral("tun")).toObject();
    const QJsonObject ipv6 = networkDefaults.value(QStringLiteral("ipv6")).toObject();

    language = stringValue(interface, QStringLiteral("language"), language);
    minimizeToTray = boolValue(interface, QStringLiteral("minimizeToTray"), minimizeToTray);
    launchAtLogin = boolValue(startup, QStringLiteral("launchAtLogin"), launchAtLogin);
    restoreActiveConnections = boolValue(startup, QStringLiteral("restorePreviouslyActiveConnections"),
                                         restoreActiveConnections);
    const QJsonObject notificationsObject = routing.value(QStringLiteral("notifications")).toObject();
    notifications = boolValue(notificationsObject, QStringLiteral("enabled"), notifications);
    logLevel = stringValue(logging, QStringLiteral("level"), logLevel);
    ipv6Mode = stringValue(ipv6, QStringLiteral("mode"), ipv6Mode);
    tunStack = stringValue(tun, QStringLiteral("stack"), tunStack);
    tunMtu = intValue(tun, QStringLiteral("mtu"), tunMtu);
    privateRangesBypass = boolValue(tun, QStringLiteral("privateRangesBypass"),
                                    privateRangesBypass);
    dnsHijack = false;
    routingEnabled = false;
}

QString AppSettings::resolvedLanguage() const
{
    if (language == QStringLiteral("ru") || language == QStringLiteral("en"))
        return language;
    return QLocale::system().language() == QLocale::Russian ? QStringLiteral("ru")
                                                             : QStringLiteral("en");
}

QString formatTarget(const Target& target, const RoutingProfile* profile, const QString& language)
{
    const bool ru = language == QStringLiteral("ru");
    switch (target.kind) {
    case TargetKind::Direct:
        return ru ? QStringLiteral("Напрямую") : QStringLiteral("Direct");
    case TargetKind::Block:
        return ru ? QStringLiteral("Блокировать") : QStringLiteral("Block");
    case TargetKind::Connection:
    default: {
        QString label = target.connectionRef;
        if (profile) {
            if (const ConnectionSlot* slot = profile->slot(target.connectionRef)) {
                if (slot->label.has_value())
                    label = slot->label->display(language);
                else if (!slot->suggestedType.isEmpty())
                    label = QStringLiteral("%1 (%2)").arg(slot->ref, slot->suggestedType);
            }
        }
        return ru ? QStringLiteral("Через %1").arg(label) : QStringLiteral("Via %1").arg(label);
    }
    }
}

QString formatAddressesSummary(const Addresses& addresses, int maxItems)
{
    QStringList parts;
    for (const QString& domain : addresses.domains)
        parts.append(domain);
    for (const QString& list : addresses.readyLists)
        parts.append(QStringLiteral("[%1]").arg(list));
    for (const QString& cidr : addresses.ipCidrs)
        parts.append(cidr);
    if (parts.size() <= maxItems)
        return parts.join(QStringLiteral(", "));
    return parts.mid(0, maxItems).join(QStringLiteral(", "))
        + QStringLiteral(" +%1").arg(parts.size() - maxItems);
}

} // namespace vpn
