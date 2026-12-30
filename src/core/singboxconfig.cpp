#include "singboxconfig.h"

#include "ruleengine.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QSet>

#include <algorithm>

namespace vpn {
namespace {

QString withPrefix(const QString& address)
{
    const QString trimmed = address.trimmed();
    if (trimmed.isEmpty() || trimmed.contains(QLatin1Char('/')))
        return trimmed;
    return trimmed + (trimmed.contains(QLatin1Char(':')) ? QStringLiteral("/128")
                                                         : QStringLiteral("/32"));
}

QJsonArray stringArray(const QStringList& values)
{
    return QJsonArray::fromStringList(values);
}

QJsonObject mapTls(const QJsonObject& tls)
{
    QJsonObject result;
    if (!tls.value(QStringLiteral("enabled")).toBool(false))
        return result;
    result.insert(QStringLiteral("enabled"), true);

    const QString serverName = tls.value(QStringLiteral("serverName")).toString();
    if (!serverName.isEmpty())
        result.insert(QStringLiteral("server_name"), serverName);
    if (tls.value(QStringLiteral("insecure")).toBool(false))
        result.insert(QStringLiteral("insecure"), true);
    const QJsonArray alpn = tls.value(QStringLiteral("alpn")).toArray();
    if (!alpn.isEmpty())
        result.insert(QStringLiteral("alpn"), alpn);

    const QJsonObject utls = tls.value(QStringLiteral("utls")).toObject();
    const QString fingerprint = utls.value(QStringLiteral("fingerprint")).toString();
    if (utls.value(QStringLiteral("enabled")).toBool(false) && !fingerprint.isEmpty()) {
        result.insert(QStringLiteral("utls"),
                      QJsonObject{{QStringLiteral("enabled"), true},
                                  {QStringLiteral("fingerprint"), fingerprint}});
    }

    const QJsonObject reality = tls.value(QStringLiteral("reality")).toObject();
    if (reality.value(QStringLiteral("enabled")).toBool(false)) {
        QJsonObject realityValue{{QStringLiteral("enabled"), true}};
        const QString publicKey = reality.value(QStringLiteral("publicKey")).toString();
        if (!publicKey.isEmpty())
            realityValue.insert(QStringLiteral("public_key"), publicKey);
        const QString shortId = reality.value(QStringLiteral("shortId")).toString();
        if (!shortId.isEmpty())
            realityValue.insert(QStringLiteral("short_id"), shortId);
        result.insert(QStringLiteral("reality"), realityValue);
        if (!result.contains(QStringLiteral("utls"))) {
            result.insert(QStringLiteral("utls"),
                          QJsonObject{{QStringLiteral("enabled"), true},
                                      {QStringLiteral("fingerprint"), QStringLiteral("chrome")}});
        }
    }
    return result;
}

QJsonObject mapTransport(const QJsonObject& transport)
{
    QString type = transport.value(QStringLiteral("type")).toString();
    if (type.isEmpty() || type == QStringLiteral("tcp") || type == QStringLiteral("none"))
        return {};
    if (type == QStringLiteral("h2"))
        type = QStringLiteral("http");

    QJsonObject result{{QStringLiteral("type"), type}};
    const QString path = transport.value(QStringLiteral("path")).toString();
    const QString host = transport.value(QStringLiteral("host")).toString();
    if (type == QStringLiteral("ws")) {
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty()) {
            result.insert(QStringLiteral("headers"),
                          QJsonObject{{QStringLiteral("Host"), host}});
        }
    } else if (type == QStringLiteral("http")) {
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty()) {
            result.insert(QStringLiteral("host"),
                          QJsonArray::fromStringList(host.split(QLatin1Char(','), Qt::SkipEmptyParts)));
        }
    } else if (type == QStringLiteral("httpupgrade")) {
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty())
            result.insert(QStringLiteral("host"), host);
    } else if (type == QStringLiteral("grpc")) {
        result.insert(QStringLiteral("service_name"),
                      transport.value(QStringLiteral("serviceName")).toString());
    } else if (type == QStringLiteral("quic")) {
        // No extra fields.
    }
    return result;
}

bool buildWireGuard(const Connection& connection, const QJsonObject& secrets,
                    QJsonObject* object, QString* error)
{
    const QJsonObject config = connection.config;
    const QJsonArray addresses = config.value(QStringLiteral("addresses")).toArray();
    if (addresses.isEmpty()) {
        *error = QStringLiteral("no interface address");
        return false;
    }
    const QString privateKey = secrets.value(QStringLiteral("privateKey")).toString();
    if (privateKey.isEmpty()) {
        *error = QStringLiteral("no private key");
        return false;
    }

    QJsonObject endpoint{{QStringLiteral("type"), QStringLiteral("wireguard")},
                         {QStringLiteral("tag"), connectionTag(connection.id)}};
    QJsonArray addressArray;
    for (const QJsonValue& value : addresses) {
        const QString address = withPrefix(value.toString());
        if (!address.isEmpty())
            addressArray.append(address);
    }
    if (addressArray.isEmpty()) {
        *error = QStringLiteral("interface address list is empty after normalisation");
        return false;
    }
    endpoint.insert(QStringLiteral("address"), addressArray);
    endpoint.insert(QStringLiteral("private_key"), privateKey);

    const int mtu = config.value(QStringLiteral("mtu")).toInt();
    if (mtu > 0)
        endpoint.insert(QStringLiteral("mtu"), mtu);
    const int listenPort = config.value(QStringLiteral("listenPort")).toInt();
    if (listenPort > 0)
        endpoint.insert(QStringLiteral("listen_port"), listenPort);

    const QJsonObject presharedKeys = secrets.value(QStringLiteral("presharedKeys")).toObject();
    QJsonArray peers;
    for (const QJsonValue& value : config.value(QStringLiteral("peers")).toArray()) {
        const QJsonObject peerConfig = value.toObject();
        const QString host = peerConfig.value(QStringLiteral("endpoint")).toString();
        const int port = peerConfig.value(QStringLiteral("port")).toInt();
        const QString publicKey = peerConfig.value(QStringLiteral("publicKey")).toString();
        if (host.isEmpty() || port <= 0 || publicKey.isEmpty()) {
            *error = QStringLiteral("peer is missing endpoint, port or public key");
            return false;
        }
        QJsonObject peer{{QStringLiteral("address"), host},
                         {QStringLiteral("port"), port},
                         {QStringLiteral("public_key"), publicKey}};
        const QString preshared = presharedKeys.value(publicKey).toString();
        if (!preshared.isEmpty())
            peer.insert(QStringLiteral("pre_shared_key"), preshared);

        QJsonArray allowed = peerConfig.value(QStringLiteral("allowedIps")).toArray();
        if (allowed.isEmpty()) {
            allowed = QJsonArray{QStringLiteral("0.0.0.0/0"), QStringLiteral("::/0")};
        }
        peer.insert(QStringLiteral("allowed_ips"), allowed);
        const int keepalive = peerConfig.value(QStringLiteral("persistentKeepalive")).toInt();
        if (keepalive > 0)
            peer.insert(QStringLiteral("persistent_keepalive_interval"), keepalive);
        peers.append(peer);
    }
    if (peers.isEmpty()) {
        *error = QStringLiteral("no peers");
        return false;
    }
    endpoint.insert(QStringLiteral("peers"), peers);
    *object = endpoint;
    return true;
}

bool buildOpenVpn(const Connection& connection, const QJsonObject& secrets, bool blockIpv6,
                  QJsonObject* object, QString* error)
{
    const QJsonObject config = connection.config;
    const QJsonObject tlsConfig = config.value(QStringLiteral("tls")).toObject();
    const QString ca = tlsConfig.value(QStringLiteral("ca")).toString();
    const QJsonArray fingerprints = tlsConfig.value(QStringLiteral("peerFingerprint")).toArray();
    if (ca.isEmpty() && fingerprints.isEmpty()) {
        *error = QStringLiteral("no inline CA certificate or peer fingerprint");
        return false;
    }

    QJsonObject endpoint{{QStringLiteral("type"), QStringLiteral("openvpn-client")},
                         {QStringLiteral("tag"), connectionTag(connection.id)},
                         {QStringLiteral("mode"), QStringLiteral("tls")}};

    const QJsonArray servers = config.value(QStringLiteral("servers")).toArray();
    if (!servers.isEmpty()) {
        QJsonArray serverArray;
        for (const QJsonValue& value : servers) {
            const QJsonObject server = value.toObject();
            QJsonObject entry{{QStringLiteral("server"), server.value(QStringLiteral("server")).toString()},
                              {QStringLiteral("server_port"), server.value(QStringLiteral("port")).toInt()}};
            const QString network = server.value(QStringLiteral("network")).toString();
            if (!network.isEmpty())
                entry.insert(QStringLiteral("network"), network);
            serverArray.append(entry);
        }
        endpoint.insert(QStringLiteral("servers"), serverArray);
    } else {
        const QString server = config.value(QStringLiteral("server")).toString();
        const int port = config.value(QStringLiteral("port")).toInt();
        if (server.isEmpty() || port <= 0) {
            *error = QStringLiteral("server address or port is missing");
            return false;
        }
        endpoint.insert(QStringLiteral("server"), server);
        endpoint.insert(QStringLiteral("server_port"), port);
    }

    const QString network = config.value(QStringLiteral("network")).toString();
    if (!network.isEmpty())
        endpoint.insert(QStringLiteral("network"), network);
    if (config.value(QStringLiteral("remoteRandom")).toBool(false))
        endpoint.insert(QStringLiteral("remote_random"), true);
    const QString topology = config.value(QStringLiteral("topology")).toString();
    if (!topology.isEmpty())
        endpoint.insert(QStringLiteral("topology"), topology);

    QJsonObject tls;
    const QString serverName = tlsConfig.value(QStringLiteral("serverName")).toString();
    if (!serverName.isEmpty()) {
        tls.insert(QStringLiteral("server_name"), serverName);
        const QString type = tlsConfig.value(QStringLiteral("serverNameType")).toString();
        tls.insert(QStringLiteral("server_name_type"),
                   type.isEmpty() ? QStringLiteral("name") : type);
    }
    if (!ca.isEmpty())
        tls.insert(QStringLiteral("certificate"), ca);
    if (!fingerprints.isEmpty())
        tls.insert(QStringLiteral("peer_fingerprint"), fingerprints);

    const QString clientCertificate = tlsConfig.value(QStringLiteral("clientCertificate")).toString();
    const QString clientKey = secrets.value(QStringLiteral("clientKey")).toString();
    if (clientCertificate.isEmpty() != clientKey.isEmpty()) {
        *error = QStringLiteral("client certificate and client key must both be present");
        return false;
    }
    if (!clientCertificate.isEmpty()) {
        tls.insert(QStringLiteral("client_certificate"), clientCertificate);
        tls.insert(QStringLiteral("client_key"), clientKey);
    }

    const QString versionMin = tlsConfig.value(QStringLiteral("versionMin")).toString();
    if (!versionMin.isEmpty())
        tls.insert(QStringLiteral("version_min"), versionMin);
    const QString remoteTls = tlsConfig.value(QStringLiteral("remoteCertificateTls")).toString();
    if (!remoteTls.isEmpty())
        tls.insert(QStringLiteral("remote_certificate_tls"), remoteTls);

    const QJsonObject wrapConfig = config.value(QStringLiteral("controlWrap")).toObject();
    const QString wrapType = wrapConfig.value(QStringLiteral("type")).toString();
    if (!wrapType.isEmpty()) {
        const QString wrapKey = secrets.value(QStringLiteral("controlWrapKey")).toString();
        if (wrapKey.isEmpty()) {
            *error = QStringLiteral("control channel wrapping key is not embedded");
            return false;
        }
        QJsonObject wrap{{QStringLiteral("type"), wrapType},
                         {QStringLiteral("key"), wrapKey}};
        const QString direction = wrapConfig.value(QStringLiteral("direction")).toString();
        if (!direction.isEmpty())
            wrap.insert(QStringLiteral("direction"), direction);
        tls.insert(QStringLiteral("control_wrap"), wrap);
    }
    endpoint.insert(QStringLiteral("tls"), tls);

    const QString username = secrets.value(QStringLiteral("username")).toString();
    const QString password = secrets.value(QStringLiteral("password")).toString();
    if (!username.isEmpty())
        endpoint.insert(QStringLiteral("username"), username);
    if (!password.isEmpty())
        endpoint.insert(QStringLiteral("password"), password);

    const QJsonArray dataCiphers = config.value(QStringLiteral("dataCiphers")).toArray();
    if (!dataCiphers.isEmpty())
        endpoint.insert(QStringLiteral("data_ciphers"), dataCiphers);
    const QString fallback = config.value(QStringLiteral("dataCiphersFallback")).toString();
    if (!fallback.isEmpty())
        endpoint.insert(QStringLiteral("data_ciphers_fallback"), fallback);
    const QString auth = config.value(QStringLiteral("auth")).toString();
    if (!auth.isEmpty())
        endpoint.insert(QStringLiteral("auth"), auth);

    const QString compression = config.value(QStringLiteral("compression")).toString();
    if (!compression.isEmpty()) {
        endpoint.insert(QStringLiteral("compression"), compression);
        if (compression != QStringLiteral("no") && compression != QStringLiteral("none")
            && compression != QStringLiteral("off") && compression != QStringLiteral("disabled"))
            endpoint.insert(QStringLiteral("allow_compression"), QStringLiteral("yes"));
    }
    const QString compressionLzo = config.value(QStringLiteral("compressionLzo")).toString();
    if (!compressionLzo.isEmpty())
        endpoint.insert(QStringLiteral("compression_lzo"), compressionLzo);

    const int fragment = config.value(QStringLiteral("fragment")).toInt();
    if (fragment > 0 && network != QStringLiteral("tcp"))
        endpoint.insert(QStringLiteral("fragment"), fragment);
    const int mssFix = config.value(QStringLiteral("mssFix")).toInt();
    if (mssFix > 0)
        endpoint.insert(QStringLiteral("mss_fix"), mssFix);
    const int mtu = config.value(QStringLiteral("mtu")).toInt();
    if (mtu > 0)
        endpoint.insert(QStringLiteral("mtu"), mtu);
    if (blockIpv6)
        endpoint.insert(QStringLiteral("block_ipv6"), true);

    const QJsonArray routes = config.value(QStringLiteral("routes")).toArray();
    if (!routes.isEmpty())
        endpoint.insert(QStringLiteral("routes"), routes);
    if (config.value(QStringLiteral("routeNoPull")).toBool(false))
        endpoint.insert(QStringLiteral("route_no_pull"), true);

    *object = endpoint;
    return true;
}

bool buildProxy(const Connection& connection, const QJsonObject& secrets,
                QJsonObject* object, QString* error)
{
    const QJsonObject config = connection.config;
    const QString server = config.value(QStringLiteral("server")).toString();
    const int port = config.value(QStringLiteral("port")).toInt();
    if (server.isEmpty() || port <= 0) {
        *error = QStringLiteral("server address or port is missing");
        return false;
    }

    QJsonObject outbound;
    switch (connection.type) {
    case ConnectionType::Vless: {
        const QString uuid = secrets.value(QStringLiteral("uuid")).toString();
        if (uuid.isEmpty()) {
            *error = QStringLiteral("no UUID");
            return false;
        }
        outbound = {{QStringLiteral("type"), QStringLiteral("vless")},
                    {QStringLiteral("tag"), connectionTag(connection.id)},
                    {QStringLiteral("server"), server},
                    {QStringLiteral("server_port"), port},
                    {QStringLiteral("uuid"), uuid}};
        const QString flow = config.value(QStringLiteral("flow")).toString();
        if (!flow.isEmpty())
            outbound.insert(QStringLiteral("flow"), flow);
        break;
    }
    case ConnectionType::Vmess: {
        const QString uuid = secrets.value(QStringLiteral("uuid")).toString();
        if (uuid.isEmpty()) {
            *error = QStringLiteral("no UUID");
            return false;
        }
        outbound = {{QStringLiteral("type"), QStringLiteral("vmess")},
                    {QStringLiteral("tag"), connectionTag(connection.id)},
                    {QStringLiteral("server"), server},
                    {QStringLiteral("server_port"), port},
                    {QStringLiteral("uuid"), uuid},
                    {QStringLiteral("security"),
                     config.value(QStringLiteral("cipher")).toString(QStringLiteral("auto"))},
                    {QStringLiteral("alter_id"),
                     config.value(QStringLiteral("alterId")).toInt()}};
        break;
    }
    case ConnectionType::Trojan: {
        const QString password = secrets.value(QStringLiteral("password")).toString();
        if (password.isEmpty()) {
            *error = QStringLiteral("no password");
            return false;
        }
        outbound = {{QStringLiteral("type"), QStringLiteral("trojan")},
                    {QStringLiteral("tag"), connectionTag(connection.id)},
                    {QStringLiteral("server"), server},
                    {QStringLiteral("server_port"), port},
                    {QStringLiteral("password"), password}};
        break;
    }
    case ConnectionType::Shadowsocks: {
        const QString password = secrets.value(QStringLiteral("password")).toString();
        const QString method = config.value(QStringLiteral("method")).toString();
        if (password.isEmpty() || method.isEmpty()) {
            *error = QStringLiteral("no password or method");
            return false;
        }
        outbound = {{QStringLiteral("type"), QStringLiteral("shadowsocks")},
                    {QStringLiteral("tag"), connectionTag(connection.id)},
                    {QStringLiteral("server"), server},
                    {QStringLiteral("server_port"), port},
                    {QStringLiteral("method"), method},
                    {QStringLiteral("password"), password}};
        break;
    }
    case ConnectionType::Hysteria2: {
        const QString password = secrets.value(QStringLiteral("password")).toString();
        if (password.isEmpty()) {
            *error = QStringLiteral("no password");
            return false;
        }
        outbound = {{QStringLiteral("type"), QStringLiteral("hysteria2")},
                    {QStringLiteral("tag"), connectionTag(connection.id)},
                    {QStringLiteral("server"), server},
                    {QStringLiteral("server_port"), port},
                    {QStringLiteral("password"), password}};
        const int upMbps = config.value(QStringLiteral("upMbps")).toInt();
        if (upMbps > 0)
            outbound.insert(QStringLiteral("up_mbps"), upMbps);
        const int downMbps = config.value(QStringLiteral("downMbps")).toInt();
        if (downMbps > 0)
            outbound.insert(QStringLiteral("down_mbps"), downMbps);
        const QJsonObject obfs = config.value(QStringLiteral("obfs")).toObject();
        const QString obfsType = obfs.value(QStringLiteral("type")).toString();
        if (!obfsType.isEmpty()) {
            QJsonObject value{{QStringLiteral("type"), obfsType}};
            const QString obfsPassword = secrets.value(QStringLiteral("obfsPassword")).toString();
            if (!obfsPassword.isEmpty())
                value.insert(QStringLiteral("password"), obfsPassword);
            outbound.insert(QStringLiteral("obfs"), value);
        }
        break;
    }
    default:
        *error = QStringLiteral("not a proxy connection");
        return false;
    }

    QJsonObject tlsSource = config.value(QStringLiteral("tls")).toObject();
    if (connection.type == ConnectionType::Hysteria2)
        tlsSource.insert(QStringLiteral("enabled"), true);
    const QJsonObject tls = mapTls(tlsSource);
    if (!tls.isEmpty())
        outbound.insert(QStringLiteral("tls"), tls);
    if (connection.type != ConnectionType::Hysteria2) {
        const QJsonObject transport =
            mapTransport(config.value(QStringLiteral("transport")).toObject());
        if (!transport.isEmpty())
            outbound.insert(QStringLiteral("transport"), transport);
    }
    *object = outbound;
    return true;
}

bool buildConnectionObject(const Connection& connection, const QJsonObject& secrets,
                           bool blockIpv6, QJsonObject* object, QString* error)
{
    switch (connection.type) {
    case ConnectionType::WireGuard:
        return buildWireGuard(connection, secrets, object, error);
    case ConnectionType::AmneziaWG: {
        const QString bindInterface = connection.config.value(QStringLiteral("bindInterface")).toString();
        if (bindInterface.isEmpty()) {
            *error = QStringLiteral(
                "AmneziaWG obfuscation is not supported by the bundled sing-box core; "
                "set 'bindInterface' to an existing AmneziaWG adapter");
            return false;
        }
        *object = {{QStringLiteral("type"), QStringLiteral("direct")},
                   {QStringLiteral("tag"), connectionTag(connection.id)},
                   {QStringLiteral("bind_interface"), bindInterface}};
        return true;
    }
    case ConnectionType::OpenVPN:
        return buildOpenVpn(connection, secrets, blockIpv6, object, error);
    case ConnectionType::Vless:
    case ConnectionType::Vmess:
    case ConnectionType::Trojan:
    case ConnectionType::Shadowsocks:
    case ConnectionType::Hysteria2:
        return buildProxy(connection, secrets, object, error);
    }
    *error = QStringLiteral("unsupported connection type");
    return false;
}

QJsonObject routeAction(const Target& target, const QSet<QString>& usableSlots)
{
    if (target.kind == TargetKind::Block)
        return {{QStringLiteral("action"), QStringLiteral("reject")}};
    if (target.kind == TargetKind::Direct)
        return {{QStringLiteral("action"), QStringLiteral("route")},
                {QStringLiteral("outbound"), QStringLiteral("direct")}};
    if (usableSlots.contains(target.connectionRef))
        return {{QStringLiteral("action"), QStringLiteral("route")},
                {QStringLiteral("outbound"), slotTag(target.connectionRef)}};
    return {{QStringLiteral("action"), QStringLiteral("reject")}};
}

QJsonObject dnsAction(const Target& target, const QSet<QString>& usableSlots,
                      const QString& localDnsTag)
{
    if (target.kind == TargetKind::Block)
        return {{QStringLiteral("action"), QStringLiteral("reject")}};
    if (target.kind == TargetKind::Direct)
        return {{QStringLiteral("action"), QStringLiteral("route")},
                {QStringLiteral("server"), localDnsTag}};
    if (usableSlots.contains(target.connectionRef))
        return {{QStringLiteral("action"), QStringLiteral("route")},
                {QStringLiteral("server"), QStringLiteral("dns-") + target.connectionRef}};
    return {{QStringLiteral("action"), QStringLiteral("reject")}};
}

void appendDomainRule(QJsonArray& rules, bool exact, const QStringList& domains,
                      const QJsonObject& action)
{
    if (domains.isEmpty())
        return;
    QJsonObject rule = action;
    rule.insert(exact ? QStringLiteral("domain") : QStringLiteral("domain_suffix"),
                stringArray(domains));
    rules.append(rule);
}

QString firstDnsServer(const Connection& connection)
{
    for (const QJsonValue& value : connection.config.value(QStringLiteral("dns")).toArray()) {
        const QString entry = value.toString().trimmed();
        if (!entry.isEmpty())
            return entry;
    }
    return {};
}

bool isIpLiteral(const QString& value)
{
    return IpAddress::parse(value).has_value();
}

} // namespace

QString connectionTag(const QString& connectionId)
{
    return QStringLiteral("conn-") + connectionId;
}

bool buildConnectionOutbound(const Connection& connection, const QJsonObject& secrets,
                             bool blockIpv6, QJsonObject* object, QString* error)
{
    return buildConnectionObject(connection, secrets, blockIpv6, object, error);
}

QString slotTag(const QString& slotRef)
{
    return QStringLiteral("gate-") + slotRef;
}

GenerationResult buildSingBoxConfig(const RoutingProfile& profile,
                                    const QList<Connection>& connections,
                                    const QHash<QString, QString>& slotBindings,
                                    const QHash<QString, QJsonObject>& connectionSecrets,
                                    const MaterializedLists& lists,
                                    const AppSettings& settings,
                                    const GenerationOptions& options)
{
    GenerationResult result;
    if (profile.defaultTarget.kind != TargetKind::Direct) {
        result.errors.append(QStringLiteral(
            "profile.defaultTarget must be 'direct' in policy version 1; unmatched traffic "
            "always goes direct"));
    }

    QHash<QString, Connection> byId;
    for (const Connection& connection : connections)
        byId.insert(connection.id, connection);

    // Only slots referenced by enabled rules need a selector and an outbound.
    QSet<QString> usedSlots;
    for (const Rule& rule : profile.rules) {
        if (rule.enabled && rule.target.kind == TargetKind::Connection)
            usedSlots.insert(rule.target.connectionRef);
    }
    QStringList usableSlotOrder;

    QHash<QString, QString> slotConnection;
    QHash<QString, QJsonObject> builtObjects;
    // Iterate in profile order so that the generated JSON is deterministic.
    for (const ConnectionSlot& slot : profile.connectionSlots) {
        if (!usedSlots.contains(slot.ref))
            continue;
        const QString& slotRef = slot.ref;
        const QString connectionId = slotBindings.value(slotRef);
        if (connectionId.isEmpty()) {
            result.warnings.append(
                QStringLiteral("slot '%1' is not bound to a connection; its traffic is blocked")
                    .arg(slotRef));
            continue;
        }
        const auto connectionIt = byId.constFind(connectionId);
        if (connectionIt == byId.constEnd()) {
            result.warnings.append(
                QStringLiteral("slot '%1' references unknown connection '%2'; its traffic is blocked")
                    .arg(slotRef, connectionId));
            continue;
        }
        const Connection& connection = *connectionIt;
        if (!builtObjects.contains(connectionId)) {
            QJsonObject object;
            QString error;
            const QJsonObject secrets = connectionSecrets.value(connectionId);
            if (!buildConnectionObject(connection, secrets, settings.ipv6Mode == QStringLiteral("block"),
                                       &object, &error)) {
                result.warnings.append(
                    QStringLiteral("connection '%1' is unusable: %2").arg(connection.name, error));
                continue;
            }
            builtObjects.insert(connectionId, object);
        }
        slotConnection.insert(slotRef, connectionId);
        result.usableSlots.insert(slotRef);
        usableSlotOrder.append(slotRef);
    }

    QJsonArray outbounds;
    QJsonArray endpoints;
    outbounds.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("direct")},
                                 {QStringLiteral("tag"), QStringLiteral("direct")}});
    outbounds.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("block")},
                                 {QStringLiteral("tag"), QStringLiteral("block")}});

    QSet<QString> emittedObjects;
    for (const QString& slotRef : usableSlotOrder) {
        const QString connectionId = slotConnection.value(slotRef);
        if (emittedObjects.contains(connectionId))
            continue;
        emittedObjects.insert(connectionId);
        const QJsonObject object = builtObjects.value(connectionId);
        const QString type = object.value(QStringLiteral("type")).toString();
        if (type == QStringLiteral("wireguard") || type == QStringLiteral("openvpn-client"))
            endpoints.append(object);
        else
            outbounds.append(object);
    }

    // A selector exists even for a disabled connection so that enabling it at
    // runtime only switches the selector through the Clash API.
    for (const QString& slotRef : usableSlotOrder) {
        const QString connectionId = slotConnection.value(slotRef);
        const Connection& connection = byId[connectionId];
        const QString member = connectionTag(connectionId);
        const QString defaultMember = connection.enabled ? member : QStringLiteral("block");
        outbounds.append(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("selector")},
            {QStringLiteral("tag"), slotTag(slotRef)},
            {QStringLiteral("outbounds"), QJsonArray{member, QStringLiteral("block")}},
            {QStringLiteral("default"), defaultMember},
            {QStringLiteral("interrupt_exist_connections"), true}});
        result.selectorDefaults.insert(slotRef, defaultMember);
    }

    const CompiledRoute compiled = compileRoute(profile, lists.patterns);

    QJsonArray routeRules;
    if (options.addSniffRule)
        routeRules.append(QJsonObject{{QStringLiteral("action"), QStringLiteral("sniff")}});
    if (settings.privateRangesBypass) {
        routeRules.append(QJsonObject{{QStringLiteral("ip_is_private"), true},
                                      {QStringLiteral("action"), QStringLiteral("route")},
                                      {QStringLiteral("outbound"), QStringLiteral("direct")}});
    }
    if (settings.ipv6Mode == QStringLiteral("block") && options.blockIpv6) {
        routeRules.append(QJsonObject{{QStringLiteral("ip_version"), 6},
                                      {QStringLiteral("action"), QStringLiteral("reject")}});
    }

    QJsonArray dnsRules;
    for (const CompiledDomainTier& tier : compiled.domainTiers) {
        for (const CompiledDomainGroup& group : tier.groups) {
            appendDomainRule(routeRules, tier.exact, group.domains,
                             routeAction(group.target, result.usableSlots));
            appendDomainRule(dnsRules, tier.exact, group.domains,
                             dnsAction(group.target, result.usableSlots, options.localDnsTag));
        }
    }
    for (const CompiledIpTier& tier : compiled.ipTiers) {
        for (const CompiledIpGroup& group : tier.groups) {
            if (group.cidrs.isEmpty())
                continue;
            QJsonObject rule = routeAction(group.target, result.usableSlots);
            rule.insert(QStringLiteral("ip_cidr"), stringArray(group.cidrs));
            routeRules.append(rule);
        }
    }

    QJsonArray dnsServers;
    dnsServers.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("local")},
                                  {QStringLiteral("tag"), options.localDnsTag}});
    for (const QString& slotRef : usableSlotOrder) {
        const Connection& connection = byId[slotConnection.value(slotRef)];
        const QString dns = firstDnsServer(connection);
        QJsonObject server{{QStringLiteral("tag"), QStringLiteral("dns-") + slotRef},
                           {QStringLiteral("detour"), slotTag(slotRef)}};
        if (!dns.isEmpty() && isIpLiteral(dns)) {
            server.insert(QStringLiteral("type"), QStringLiteral("udp"));
            server.insert(QStringLiteral("server"), dns);
            server.insert(QStringLiteral("server_port"), 53);
        } else {
            server.insert(QStringLiteral("type"), QStringLiteral("https"));
            server.insert(QStringLiteral("server"), options.remoteDnsAddress);
            server.insert(QStringLiteral("server_port"), 443);
            if (!isIpLiteral(options.remoteDnsAddress))
                server.insert(QStringLiteral("domain_resolver"), options.localDnsTag);
        }
        dnsServers.append(server);
    }

    QJsonObject dns{{QStringLiteral("servers"), dnsServers},
                    {QStringLiteral("rules"), dnsRules},
                    {QStringLiteral("final"), options.localDnsTag}};
    if (settings.ipv6Mode == QStringLiteral("block"))
        dns.insert(QStringLiteral("strategy"), QStringLiteral("ipv4_only"));

    QJsonArray tunAddresses;
    tunAddresses.append(options.tunAddressV4);
    if (settings.ipv6Mode == QStringLiteral("tunnel"))
        tunAddresses.append(options.tunAddressV6);

    // Keep local/LAN/mDNS traffic out of the TUN completely so other programs
    // (Revit Server, SMB, local DNS) behave exactly as with VPN turned off.
    QStringList excluded = {
        QStringLiteral("0.0.0.0/8"), QStringLiteral("127.0.0.0/8"),
        QStringLiteral("169.254.0.0/16"), QStringLiteral("224.0.0.0/4"),
        QStringLiteral("240.0.0.0/4"), QStringLiteral("::1/128"),
        QStringLiteral("fe80::/10"), QStringLiteral("fc00::/7"),
        QStringLiteral("ff00::/8")
    };
    if (settings.privateRangesBypass) {
        excluded.append({QStringLiteral("10.0.0.0/8"), QStringLiteral("100.64.0.0/10"),
                         QStringLiteral("172.16.0.0/12"), QStringLiteral("192.168.0.0/16")});
    }

    QJsonObject tun{{QStringLiteral("type"), QStringLiteral("tun")},
                    {QStringLiteral("tag"), QStringLiteral("tun-in")},
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_MAC)
                    {QStringLiteral("interface_name"), options.tunInterfaceName},
#endif
                    {QStringLiteral("address"), tunAddresses},
                    {QStringLiteral("mtu"), settings.tunMtu},
                    {QStringLiteral("auto_route"), true},
                    {QStringLiteral("strict_route"), true},
                    {QStringLiteral("stack"), settings.tunStack},
                    {QStringLiteral("dns_mode"),
                     settings.dnsHijack ? QStringLiteral("hijack") : QStringLiteral("none")},
                     {QStringLiteral("route_exclude_address"), stringArray(excluded)}};

    QJsonObject route{{QStringLiteral("rules"), routeRules},
                      {QStringLiteral("final"), QStringLiteral("direct")},
                      {QStringLiteral("auto_detect_interface"), true},
                      {QStringLiteral("default_domain_resolver"), options.localDnsTag}};

    QJsonObject log{{QStringLiteral("level"), settings.logLevel.isEmpty()
                                                    ? QStringLiteral("info")
                                                    : settings.logLevel},
                    {QStringLiteral("timestamp"), true}};

    QJsonObject config{{QStringLiteral("log"), log},
                       {QStringLiteral("dns"), dns},
                       {QStringLiteral("inbounds"), QJsonArray{tun}},
                       {QStringLiteral("outbounds"), outbounds},
                       {QStringLiteral("route"), route}};
    if (!endpoints.isEmpty())
        config.insert(QStringLiteral("endpoints"), endpoints);

    if (options.enableClashApi && !options.clashSecret.isEmpty()) {
        QJsonObject clashApi{
            {QStringLiteral("external_controller"),
             QStringLiteral("%1:%2").arg(options.clashListen).arg(options.clashPort)},
            {QStringLiteral("secret"), options.clashSecret}};
        config.insert(QStringLiteral("experimental"),
                      QJsonObject{{QStringLiteral("clash_api"), clashApi}});
    }

    result.config = config;
    return result;
}

} // namespace vpn
