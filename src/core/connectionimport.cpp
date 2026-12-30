#include "connectionimport.h"

#include "domain.h"
#include "errors.h"
#include "subscriptioncompat.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>
#include <QUrlQuery>
#include <QUuid>

#include <algorithm>

namespace vpn {
namespace {

struct IniSection {
    QString name;
    QList<QPair<QString, QString>> values;
};

QString unquote(const QString& value)
{
    QString text = value.trimmed();
    if (text.size() >= 2
        && ((text.startsWith(QLatin1Char('"')) && text.endsWith(QLatin1Char('"')))
            || (text.startsWith(QLatin1Char('\'')) && text.endsWith(QLatin1Char('\''))))) {
        text = text.mid(1, text.size() - 2);
    }
    return text;
}

QStringList splitList(const QString& value)
{
    QStringList result;
    for (const QString& item : value.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString trimmed = unquote(item);
        if (!trimmed.isEmpty())
            result.append(trimmed);
    }
    return result;
}

bool looksLikeBase64Key(const QString& value)
{
    if (value.size() != 44 || !value.endsWith(QLatin1Char('=')))
        return false;
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9+/]{43}=$"));
    return re.match(value).hasMatch();
}

QList<IniSection> parseIni(const QString& text)
{
    QList<IniSection> sections;
    IniSection* current = nullptr;
    for (const QString& rawLine : text.split(QLatin1Char('\n'))) {
        QString line = rawLine;
        if (line.endsWith(QLatin1Char('\r')))
            line.chop(1);
        const QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#'))
            || trimmed.startsWith(QLatin1Char(';')))
            continue;
        if (trimmed.startsWith(QLatin1Char('[')) && trimmed.endsWith(QLatin1Char(']'))) {
            IniSection section;
            section.name = trimmed.mid(1, trimmed.size() - 2).trimmed().toLower();
            sections.append(section);
            current = &sections.last();
            continue;
        }
        const int equals = trimmed.indexOf(QLatin1Char('='));
        if (equals <= 0 || !current)
            continue;
        current->values.append(
            {trimmed.left(equals).trimmed().toLower(), trimmed.mid(equals + 1).trimmed()});
    }
    return sections;
}

struct EndpointParts {
    QString host;
    int port = 0;
};

EndpointParts splitEndpoint(const QString& raw)
{
    EndpointParts result;
    const QString value = raw.trimmed();
    if (value.startsWith(QLatin1Char('['))) {
        const int end = value.indexOf(QLatin1Char(']'));
        if (end > 0) {
            result.host = value.mid(1, end - 1);
            if (value.size() > end + 1 && value.at(end + 1) == QLatin1Char(':'))
                result.port = value.mid(end + 2).toInt();
            return result;
        }
    }
    const int colon = value.lastIndexOf(QLatin1Char(':'));
    if (colon > 0 && value.count(QLatin1Char(':')) == 1) {
        result.host = value.left(colon);
        result.port = value.mid(colon + 1).toInt();
    } else {
        result.host = value;
    }
    return result;
}

QJsonObject tlsObject(bool enabled)
{
    return {{QStringLiteral("enabled"), enabled}};
}

void addIfNotEmpty(QJsonObject& object, const QString& key, const QString& value)
{
    if (!value.isEmpty())
        object.insert(key, value);
}

QString decodeBase64Text(const QString& value, bool* ok)
{
    QString text = value.trimmed();
    for (const QChar ch : {QLatin1Char('\r'), QLatin1Char('\n'), QLatin1Char(' '), QLatin1Char('\t')})
        text.remove(ch);
    text.replace(QLatin1Char('-'), QLatin1Char('+'));
    text.replace(QLatin1Char('_'), QLatin1Char('/'));
    while (text.size() % 4 != 0)
        text.append(QLatin1Char('='));
    const QByteArray decoded = QByteArray::fromBase64(text.toLatin1());
    if (decoded.isEmpty()) {
        if (ok)
            *ok = false;
        return {};
    }
    const QString result = QString::fromUtf8(decoded);
    if (ok)
        *ok = !result.isEmpty();
    return result;
}

QString percentDecode(const QString& value)
{
    return QUrl::fromPercentEncoding(value.toUtf8());
}

QJsonObject buildTls(const QUrlQuery& query, const QString& security, QStringList& warnings)
{
    const bool tls = security == QStringLiteral("tls") || security == QStringLiteral("reality")
        || security == QStringLiteral("xtls");
    if (security == QStringLiteral("reality") || query.hasQueryItem(QStringLiteral("pbk"))) {
        QJsonObject tlsValue = tlsObject(true);
        addIfNotEmpty(tlsValue, QStringLiteral("serverName"),
                      percentDecode(query.queryItemValue(QStringLiteral("sni"))));
        if (query.queryItemValue(QStringLiteral("sni")).isEmpty())
            addIfNotEmpty(tlsValue, QStringLiteral("serverName"),
                          percentDecode(query.queryItemValue(QStringLiteral("host"))));
        const QString fingerprint = query.queryItemValue(QStringLiteral("fp"));
        if (!fingerprint.isEmpty()) {
            tlsValue.insert(QStringLiteral("utls"),
                            QJsonObject{{QStringLiteral("enabled"), true},
                                        {QStringLiteral("fingerprint"), fingerprint}});
        }
        QJsonObject reality{{QStringLiteral("enabled"), true},
                            {QStringLiteral("publicKey"),
                             percentDecode(query.queryItemValue(QStringLiteral("pbk")))}};
        addIfNotEmpty(reality, QStringLiteral("shortId"),
                      percentDecode(query.queryItemValue(QStringLiteral("sid"))));
        tlsValue.insert(QStringLiteral("reality"), reality);
        const QString alpn = query.queryItemValue(QStringLiteral("alpn"));
        if (!alpn.isEmpty())
            tlsValue.insert(QStringLiteral("alpn"),
                            QJsonArray::fromStringList(alpn.split(QLatin1Char(','), Qt::SkipEmptyParts)));
        return tlsValue;
    }
    if (!tls) {
        if (security == QStringLiteral("none") || security.isEmpty())
            return tlsObject(false);
        warnings.append(QStringLiteral("unsupported security '%1'; TLS disabled").arg(security));
        return tlsObject(false);
    }

    QJsonObject tlsValue = tlsObject(true);
    const QString sni = percentDecode(query.queryItemValue(QStringLiteral("sni")));
    addIfNotEmpty(tlsValue, QStringLiteral("serverName"), sni);
    if (query.queryItemValue(QStringLiteral("allowInsecure")) == QStringLiteral("1")
        || query.queryItemValue(QStringLiteral("insecure")) == QStringLiteral("1"))
        tlsValue.insert(QStringLiteral("insecure"), true);
    const QString alpn = query.queryItemValue(QStringLiteral("alpn"));
    if (!alpn.isEmpty())
        tlsValue.insert(QStringLiteral("alpn"),
                        QJsonArray::fromStringList(alpn.split(QLatin1Char(','), Qt::SkipEmptyParts)));
    const QString fingerprint = query.queryItemValue(QStringLiteral("fp"));
    if (!fingerprint.isEmpty()) {
        tlsValue.insert(QStringLiteral("utls"),
                        QJsonObject{{QStringLiteral("enabled"), true},
                                    {QStringLiteral("fingerprint"), fingerprint}});
    }
    return tlsValue;
}

QJsonObject buildTransport(const QUrlQuery& query, const QString& type, QStringList& warnings)
{
    const QString network = type.isEmpty() ? QStringLiteral("tcp") : type;
    if (network == QStringLiteral("tcp") || network == QStringLiteral("none"))
        return {};
    QJsonObject transport{{QStringLiteral("type"), network}};
    const QString path = percentDecode(query.queryItemValue(QStringLiteral("path")));
    const QString host = percentDecode(query.queryItemValue(QStringLiteral("host")));
    const QString serviceName = percentDecode(query.queryItemValue(QStringLiteral("serviceName")));
    if (network == QStringLiteral("ws")) {
        transport.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty())
            transport.insert(QStringLiteral("host"), host);
    } else if (network == QStringLiteral("grpc")) {
        transport.insert(QStringLiteral("serviceName"), serviceName);
    } else if (network == QStringLiteral("http") || network == QStringLiteral("h2")) {
        transport.insert(QStringLiteral("type"), QStringLiteral("http"));
        transport.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty())
            transport.insert(QStringLiteral("host"), QJsonArray::fromStringList(host.split(QLatin1Char(','))));
    } else if (network == QStringLiteral("httpupgrade")) {
        transport.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!host.isEmpty())
            transport.insert(QStringLiteral("host"), host);
    } else if (network == QStringLiteral("quic")) {
        warnings.append(QStringLiteral("QUIC transport is not supported in policy version 1; "
                                       "the connection may not work"));
    } else {
        warnings.append(QStringLiteral("unsupported transport '%1'").arg(network));
    }
    return transport;
}

int jsonInt(const QJsonValue& value, int fallback = 0)
{
    if (value.isDouble())
        return value.toInt(fallback);
    if (value.isString()) {
        bool ok = false;
        const int parsed = value.toString().trimmed().toInt(&ok);
        return ok ? parsed : fallback;
    }
    return fallback;
}

QString fallbackNameFromUrl(const QUrl& url, const QString& fallback)
{
    const QString fragment = percentDecode(url.fragment());
    if (!fragment.trimmed().isEmpty())
        return fragment.trimmed();
    if (!url.host().isEmpty())
        return url.host();
    return fallback;
}

// --- subscription bodies ----------------------------------------------------

// Subscription bodies may carry "#key: value" directives, comments and
// "happ://routing/..." deeplinks next to the actual payload. They are stripped
// before the payload format is detected.
QString stripSubscriptionNoise(const QString& text)
{
    QStringList kept;
    const QStringList lines = text.split(QLatin1Char('\n'));
    for (QString line : lines) {
        if (line.endsWith(QLatin1Char('\r')))
            line.chop(1);
        const QString trimmed = line.trimmed();
        if (trimmed.startsWith(QLatin1Char('#')) || trimmed.startsWith(QLatin1Char(';'))
            || trimmed.startsWith(QStringLiteral("happ://"), Qt::CaseInsensitive))
            continue;
        kept.append(line);
    }
    QString result = kept.join(QLatin1Char('\n'));
    if (result.startsWith(QChar(0xFEFF)))
        result.remove(0, 1);
    return result.trimmed();
}

bool looksLikeJsonBody(const QString& text)
{
    return text.startsWith(QLatin1Char('{')) || text.startsWith(QLatin1Char('['));
}

bool decodeBase64Subscription(const QString& text, QString* decoded)
{
    bool ok = false;
    QString value = decodeBase64Text(text, &ok);
    if (!ok)
        return false;
    value = stripSubscriptionNoise(value);
    if (value.isEmpty())
        return false;
    if (!looksLikeJsonBody(value) && !value.contains(QStringLiteral("://")))
        return false;
    if (decoded)
        *decoded = value;
    return true;
}

// --- JSON subscriptions (sing-box full configs and Xray configs) -----------

QStringList jsonStringList(const QJsonValue& value)
{
    QStringList result;
    if (value.isString()) {
        if (!value.toString().isEmpty())
            result.append(value.toString());
        return result;
    }
    if (value.isArray()) {
        for (const QJsonValue& item : value.toArray()) {
            if (item.isString() && !item.toString().isEmpty())
                result.append(item.toString());
        }
    }
    return result;
}

QString hostHeader(const QJsonValue& value)
{
    if (value.isString())
        return value.toString();
    return jsonStringList(value).join(QLatin1Char(','));
}

bool jsonFieldPresent(const QJsonValue& value)
{
    if (value.isUndefined() || value.isNull())
        return false;
    if (value.isString())
        return !value.toString().isEmpty();
    if (value.isArray())
        return !value.toArray().isEmpty();
    if (value.isObject())
        return !value.toObject().isEmpty();
    if (value.isBool())
        return value.toBool();
    return true;
}

void warnDroppedFields(const QJsonObject& object, const QStringList& fields,
                       const QString& prefix, QStringList* warnings)
{
    if (!warnings)
        return;
    QStringList dropped;
    for (const QString& field : fields) {
        if (jsonFieldPresent(object.value(field)))
            dropped.append(field);
    }
    if (!dropped.isEmpty()) {
        warnings->append(QStringLiteral("%1 %2 ignored; not supported by the bundled core")
                             .arg(prefix, dropped.join(QStringLiteral(", "))));
    }
}

QJsonObject importSingBoxTls(const QJsonObject& tls, QStringList* warnings)
{
    const QJsonObject reality = tls.value(QStringLiteral("reality")).toObject();
    const bool realityEnabled = reality.value(QStringLiteral("enabled")).toBool(false);
    const bool enabled = tls.value(QStringLiteral("enabled")).toBool(false) || realityEnabled;
    QJsonObject result{{QStringLiteral("enabled"), enabled}};
    if (!enabled)
        return result;

    addIfNotEmpty(result, QStringLiteral("serverName"),
                  tls.value(QStringLiteral("server_name")).toString());
    if (tls.value(QStringLiteral("insecure")).toBool(false))
        result.insert(QStringLiteral("insecure"), true);
    const QStringList alpn = jsonStringList(tls.value(QStringLiteral("alpn")));
    if (!alpn.isEmpty())
        result.insert(QStringLiteral("alpn"), QJsonArray::fromStringList(alpn));

    const QJsonObject utls = tls.value(QStringLiteral("utls")).toObject();
    const QString fingerprint = utls.value(QStringLiteral("fingerprint")).toString();
    if (utls.value(QStringLiteral("enabled")).toBool(false) && !fingerprint.isEmpty()) {
        result.insert(QStringLiteral("utls"),
                      QJsonObject{{QStringLiteral("enabled"), true},
                                  {QStringLiteral("fingerprint"), fingerprint}});
    }

    if (realityEnabled) {
        QJsonObject realityValue{{QStringLiteral("enabled"), true}};
        addIfNotEmpty(realityValue, QStringLiteral("publicKey"),
                      reality.value(QStringLiteral("public_key")).toString());
        addIfNotEmpty(realityValue, QStringLiteral("shortId"),
                      reality.value(QStringLiteral("short_id")).toString());
        result.insert(QStringLiteral("reality"), realityValue);
        if (!result.contains(QStringLiteral("utls"))) {
            result.insert(QStringLiteral("utls"),
                          QJsonObject{{QStringLiteral("enabled"), true},
                                      {QStringLiteral("fingerprint"), QStringLiteral("chrome")}});
        }
    }

    warnDroppedFields(tls,
                      {QStringLiteral("certificate"), QStringLiteral("certificate_path"),
                       QStringLiteral("client_certificate"), QStringLiteral("client_certificate_path"),
                       QStringLiteral("client_key"), QStringLiteral("client_key_path"),
                       QStringLiteral("key"), QStringLiteral("key_path"), QStringLiteral("ech")},
                      QStringLiteral("TLS option(s)"), warnings);
    return result;
}

QJsonObject importSingBoxTransport(const QJsonObject& transport, QStringList* warnings)
{
    QString type = transport.value(QStringLiteral("type")).toString().toLower();
    if (type.isEmpty() || type == QStringLiteral("tcp") || type == QStringLiteral("none"))
        return {};
    if (type == QStringLiteral("h2"))
        type = QStringLiteral("http");

    QJsonObject result{{QStringLiteral("type"), type}};
    if (type == QStringLiteral("ws")) {
        const QString path = transport.value(QStringLiteral("path")).toString();
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        QString host = hostHeader(transport.value(QStringLiteral("headers"))
                                      .toObject()
                                      .value(QStringLiteral("Host")));
        if (host.isEmpty())
            host = hostHeader(transport.value(QStringLiteral("host")));
        addIfNotEmpty(result, QStringLiteral("host"), host);
        warnDroppedFields(transport, {QStringLiteral("max_early_data"),
                                      QStringLiteral("early_data_header_name")},
                          QStringLiteral("WebSocket option(s)"), warnings);
    } else if (type == QStringLiteral("http")) {
        const QString path = transport.value(QStringLiteral("path")).toString();
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        const QStringList hosts = jsonStringList(transport.value(QStringLiteral("host")));
        if (!hosts.isEmpty())
            result.insert(QStringLiteral("host"), hosts.join(QLatin1Char(',')));
    } else if (type == QStringLiteral("httpupgrade")) {
        const QString path = transport.value(QStringLiteral("path")).toString();
        result.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        addIfNotEmpty(result, QStringLiteral("host"),
                      transport.value(QStringLiteral("host")).toString());
    } else if (type == QStringLiteral("grpc")) {
        result.insert(QStringLiteral("serviceName"),
                      transport.value(QStringLiteral("service_name")).toString());
    } else if (type == QStringLiteral("quic")) {
        if (warnings) {
            warnings->append(QStringLiteral(
                "QUIC transport is not supported in policy version 1; the connection may not work"));
        }
    } else {
        if (warnings)
            warnings->append(QStringLiteral("transport '%1' is not supported").arg(type));
    }
    return result;
}

struct OutboundParse {
    bool infra = false;
    bool ok = false;
    Connection connection;
    QStringList warnings;
};

OutboundParse parseSingBoxOutbound(const QJsonObject& out)
{
    OutboundParse parsed;
    QStringList warnings;
    const QString type = out.value(QStringLiteral("type")).toString().toLower();
    if (type.isEmpty()) {
        parsed.warnings.append(QStringLiteral("outbound has no type"));
        return parsed;
    }

    static const QSet<QString> infra = {
        QStringLiteral("direct"), QStringLiteral("block"), QStringLiteral("dns"),
        QStringLiteral("selector"), QStringLiteral("urltest"), QStringLiteral("loadbalance")};
    if (infra.contains(type)) {
        parsed.infra = true;
        return parsed;
    }

    Connection connection;
    QJsonObject config;
    QJsonObject secrets;

    if (type == QStringLiteral("wireguard")) {
        QStringList addresses = jsonStringList(out.value(QStringLiteral("address")));
        if (addresses.isEmpty())
            addresses = jsonStringList(out.value(QStringLiteral("local_address")));
        const QString privateKey = out.value(QStringLiteral("private_key")).toString();
        const QString server = out.value(QStringLiteral("server")).toString();
        const bool hasPeers = out.value(QStringLiteral("peers")).isArray()
            && !out.value(QStringLiteral("peers")).toArray().isEmpty();
        if (addresses.isEmpty()) {
            parsed.warnings.append(QStringLiteral("wireguard outbound has no address"));
            return parsed;
        }
        if (privateKey.isEmpty()) {
            parsed.warnings.append(QStringLiteral("wireguard outbound has no private_key"));
            return parsed;
        }
        config.insert(QStringLiteral("addresses"), QJsonArray::fromStringList(addresses));
        const int mtu = jsonInt(out.value(QStringLiteral("mtu")));
        if (mtu > 0)
            config.insert(QStringLiteral("mtu"), mtu);
        const int listenPort = jsonInt(out.value(QStringLiteral("listen_port")));
        if (listenPort > 0)
            config.insert(QStringLiteral("listenPort"), listenPort);

        QJsonArray peers;
        QJsonObject presharedKeys;
        auto addPeer = [&](const QString& endpoint, int port, const QString& publicKey,
                           const QJsonValue& allowedIps, const QJsonValue& keepalive,
                           const QString& preshared) {
            if (endpoint.isEmpty() || port <= 0 || publicKey.isEmpty())
                return false;
            QJsonObject peer{{QStringLiteral("endpoint"), endpoint},
                             {QStringLiteral("port"), port},
                             {QStringLiteral("publicKey"), publicKey}};
            const QStringList allowed = jsonStringList(allowedIps);
            if (!allowed.isEmpty())
                peer.insert(QStringLiteral("allowedIps"), QJsonArray::fromStringList(allowed));
            const int keepaliveSeconds = jsonInt(keepalive);
            if (keepaliveSeconds > 0)
                peer.insert(QStringLiteral("persistentKeepalive"), keepaliveSeconds);
            if (!preshared.isEmpty())
                presharedKeys.insert(publicKey, preshared);
            peers.append(peer);
            return true;
        };
        if (hasPeers) {
            for (const QJsonValue& value : out.value(QStringLiteral("peers")).toArray()) {
                const QJsonObject peer = value.toObject();
                if (!addPeer(peer.value(QStringLiteral("address")).toString(),
                             jsonInt(peer.value(QStringLiteral("port"))),
                             peer.value(QStringLiteral("public_key")).toString(),
                             peer.value(QStringLiteral("allowed_ips")),
                             peer.value(QStringLiteral("persistent_keepalive_interval")),
                             peer.value(QStringLiteral("pre_shared_key")).toString())) {
                    warnings.append(
                        QStringLiteral("wireguard peer is missing address, port or public_key"));
                }
            }
        } else if (!server.isEmpty()) {
            // Older sing-box wireguard outbound form.
            if (!addPeer(server, jsonInt(out.value(QStringLiteral("server_port"))),
                         out.value(QStringLiteral("peer_public_key")).toString(),
                         out.value(QStringLiteral("allowed_ips")),
                         out.value(QStringLiteral("persistent_keepalive_interval")),
                         out.value(QStringLiteral("pre_shared_key")).toString())) {
                warnings.append(
                    QStringLiteral("wireguard outbound is missing server_port, peer_public_key or allowed_ips"));
            }
        }
        if (peers.isEmpty()) {
            if (warnings.isEmpty())
                warnings.append(QStringLiteral("wireguard outbound has no peers"));
            parsed.warnings = warnings;
            return parsed;
        }
        config.insert(QStringLiteral("peers"), peers);
        secrets.insert(QStringLiteral("privateKey"), privateKey);
        if (!presharedKeys.isEmpty())
            secrets.insert(QStringLiteral("presharedKeys"), presharedKeys);
        connection.type = ConnectionType::WireGuard;
    } else if (type == QStringLiteral("vless") || type == QStringLiteral("vmess")
               || type == QStringLiteral("trojan") || type == QStringLiteral("shadowsocks")
               || type == QStringLiteral("hysteria2")) {
        const QString server = out.value(QStringLiteral("server")).toString();
        int port = jsonInt(out.value(QStringLiteral("server_port")));
        const QJsonArray portRanges = out.value(QStringLiteral("server_ports")).toArray();
        if (type == QStringLiteral("hysteria2") && port <= 0 && !portRanges.isEmpty()) {
            const QString first = portRanges.first().toString();
            const QString firstPort =
                first.section(QLatin1Char(':'), 0, 0).section(QLatin1Char(','), 0, 0);
            port = firstPort.toInt();
            if (port > 0) {
                warnings.append(QStringLiteral(
                    "Hysteria2 port hopping is not supported; using server port %1").arg(port));
            }
        }
        if (server.isEmpty() || port <= 0) {
            parsed.warnings = QStringList{
                QStringLiteral("%1 outbound is missing server or server_port").arg(type)};
            return parsed;
        }
        config.insert(QStringLiteral("server"), server);
        config.insert(QStringLiteral("port"), port);

        const QJsonObject tls = out.value(QStringLiteral("tls")).toObject();
        if (type == QStringLiteral("hysteria2")) {
            // Hysteria2 always runs over TLS; make sure the stored profile has it enabled.
            QJsonObject forced = tls;
            forced.insert(QStringLiteral("enabled"), true);
            config.insert(QStringLiteral("tls"), importSingBoxTls(forced, &warnings));
        } else if (type != QStringLiteral("shadowsocks")) {
            config.insert(QStringLiteral("tls"), importSingBoxTls(tls, &warnings));
        }

        if (type == QStringLiteral("vless") || type == QStringLiteral("vmess")
            || type == QStringLiteral("trojan")) {
            const QJsonObject transport =
                importSingBoxTransport(out.value(QStringLiteral("transport")).toObject(), &warnings);
            if (!transport.isEmpty())
                config.insert(QStringLiteral("transport"), transport);
        }

        if (type == QStringLiteral("vless")) {
            const QString uuid = out.value(QStringLiteral("uuid")).toString();
            if (uuid.isEmpty()) {
                parsed.warnings = QStringList{QStringLiteral("vless outbound has no uuid")};
                return parsed;
            }
            secrets.insert(QStringLiteral("uuid"), uuid);
            const QString flow = out.value(QStringLiteral("flow")).toString();
            if (!flow.isEmpty())
                config.insert(QStringLiteral("flow"), flow);
            const QString encryption = out.value(QStringLiteral("encryption")).toString();
            if (!encryption.isEmpty() && encryption != QStringLiteral("none")) {
                warnings.append(QStringLiteral(
                    "VLESS encryption '%1' is not supported; the connection may not work")
                                    .arg(encryption));
            }
            const QJsonObject mappedTls = config.value(QStringLiteral("tls")).toObject();
            const bool reality =
                mappedTls.value(QStringLiteral("reality")).toObject().value(QStringLiteral("enabled")).toBool(false);
            const bool tlsEnabled = mappedTls.value(QStringLiteral("enabled")).toBool(false);
            config.insert(QStringLiteral("security"),
                          reality ? QStringLiteral("reality")
                                  : (tlsEnabled ? QStringLiteral("tls") : QStringLiteral("none")));
            connection.type = ConnectionType::Vless;
        } else if (type == QStringLiteral("vmess")) {
            const QString uuid = out.value(QStringLiteral("uuid")).toString();
            if (uuid.isEmpty()) {
                parsed.warnings = QStringList{QStringLiteral("vmess outbound has no uuid")};
                return parsed;
            }
            secrets.insert(QStringLiteral("uuid"), uuid);
            QString cipher = out.value(QStringLiteral("security")).toString();
            if (cipher.isEmpty())
                cipher = QStringLiteral("auto");
            config.insert(QStringLiteral("cipher"), cipher);
            config.insert(QStringLiteral("alterId"), jsonInt(out.value(QStringLiteral("alter_id"))));
            connection.type = ConnectionType::Vmess;
        } else if (type == QStringLiteral("trojan")) {
            const QString password = out.value(QStringLiteral("password")).toString();
            if (password.isEmpty()) {
                parsed.warnings = QStringList{QStringLiteral("trojan outbound has no password")};
                return parsed;
            }
            secrets.insert(QStringLiteral("password"), password);
            connection.type = ConnectionType::Trojan;
        } else if (type == QStringLiteral("shadowsocks")) {
            const QString method = out.value(QStringLiteral("method")).toString();
            const QString password = out.value(QStringLiteral("password")).toString();
            if (method.isEmpty() || password.isEmpty()) {
                parsed.warnings = QStringList{
                    QStringLiteral("shadowsocks outbound has no method or password")};
                return parsed;
            }
            config.insert(QStringLiteral("method"), method);
            secrets.insert(QStringLiteral("password"), password);
            if (!out.value(QStringLiteral("plugin")).toString().isEmpty()) {
                warnings.append(
                    QStringLiteral("Shadowsocks plugins are not supported in 1.0"));
            }
            connection.type = ConnectionType::Shadowsocks;
        } else {
            const QString password = out.value(QStringLiteral("password")).toString();
            if (password.isEmpty()) {
                parsed.warnings = QStringList{QStringLiteral("hysteria2 outbound has no password")};
                return parsed;
            }
            secrets.insert(QStringLiteral("password"), password);
            const int upMbps = jsonInt(out.value(QStringLiteral("up_mbps")));
            if (upMbps > 0)
                config.insert(QStringLiteral("upMbps"), upMbps);
            const int downMbps = jsonInt(out.value(QStringLiteral("down_mbps")));
            if (downMbps > 0)
                config.insert(QStringLiteral("downMbps"), downMbps);
            const QJsonObject obfs = out.value(QStringLiteral("obfs")).toObject();
            const QString obfsType = obfs.value(QStringLiteral("type")).toString();
            if (!obfsType.isEmpty()) {
                // The obfuscation password is a secret and stays out of state.json.
                config.insert(QStringLiteral("obfs"), QJsonObject{{QStringLiteral("type"), obfsType}});
                const QString obfsPassword = obfs.value(QStringLiteral("password")).toString();
                if (!obfsPassword.isEmpty())
                    secrets.insert(QStringLiteral("obfsPassword"), obfsPassword);
            }
            if (!portRanges.isEmpty() && jsonInt(out.value(QStringLiteral("server_port"))) > 0) {
                warnings.append(QStringLiteral(
                    "Hysteria2 port hopping (server_ports) is not supported; using server_port"));
            }
            connection.type = ConnectionType::Hysteria2;
        }
    } else {
        parsed.warnings.append(
            QStringLiteral("unsupported sing-box outbound type '%1'").arg(type));
        return parsed;
    }

    connection.config = config;
    connection.secrets = secrets;
    connection.warnings = warnings;
    parsed.connection = connection;
    parsed.warnings = warnings;
    parsed.ok = true;
    return parsed;
}

QJsonObject importXrayTls(const QJsonObject& stream, QStringList* warnings)
{
    QString security = stream.value(QStringLiteral("security")).toString().toLower();
    const bool reality = security == QStringLiteral("reality");
    const bool tls = security == QStringLiteral("tls") || security == QStringLiteral("xtls") || reality;
    if (!tls)
        return {{QStringLiteral("enabled"), false}};
    if (security == QStringLiteral("xtls"))
        security = QStringLiteral("tls");

    const QJsonObject tlsSettings = stream.value(QStringLiteral("tlsSettings")).toObject();
    const QJsonObject realitySettings = stream.value(QStringLiteral("realitySettings")).toObject();
    QJsonObject result{{QStringLiteral("enabled"), true}};
    QString serverName = reality ? realitySettings.value(QStringLiteral("serverName")).toString()
                                 : tlsSettings.value(QStringLiteral("serverName")).toString();
    if (serverName.isEmpty())
        serverName = tlsSettings.value(QStringLiteral("serverName")).toString();
    addIfNotEmpty(result, QStringLiteral("serverName"), serverName);
    if (tlsSettings.value(QStringLiteral("allowInsecure")).toBool(false))
        result.insert(QStringLiteral("insecure"), true);
    const QStringList alpn = jsonStringList(tlsSettings.value(QStringLiteral("alpn")));
    if (!alpn.isEmpty())
        result.insert(QStringLiteral("alpn"), QJsonArray::fromStringList(alpn));

    QString fingerprint;
    if (reality) {
        fingerprint = realitySettings.value(QStringLiteral("fingerprint")).toString();
        if (fingerprint.isEmpty())
            fingerprint = tlsSettings.value(QStringLiteral("fingerprint")).toString();
        QJsonObject realityValue{{QStringLiteral("enabled"), true}};
        // Xray accepts either the legacy "password" or "publicKey" field.
        QString publicKey = realitySettings.value(QStringLiteral("password")).toString();
        if (publicKey.isEmpty())
            publicKey = realitySettings.value(QStringLiteral("publicKey")).toString();
        addIfNotEmpty(realityValue, QStringLiteral("publicKey"), publicKey);
        addIfNotEmpty(realityValue, QStringLiteral("shortId"),
                      realitySettings.value(QStringLiteral("shortId")).toString());
        result.insert(QStringLiteral("reality"), realityValue);
        if (fingerprint.isEmpty())
            fingerprint = QStringLiteral("chrome");
    } else {
        fingerprint = tlsSettings.value(QStringLiteral("fingerprint")).toString();
    }
    if (!fingerprint.isEmpty()) {
        result.insert(QStringLiteral("utls"),
                      QJsonObject{{QStringLiteral("enabled"), true},
                                  {QStringLiteral("fingerprint"), fingerprint}});
    }
    warnDroppedFields(tlsSettings,
                      {QStringLiteral("certificates"), QStringLiteral("pinnedPeerCertSha256"),
                       QStringLiteral("verifyPeerCertByName"), QStringLiteral("disableSystemRoot")},
                      QStringLiteral("TLS option(s)"), warnings);
    return result;
}

QJsonObject importXrayTransport(const QJsonObject& stream, QStringList* warnings)
{
    QString network = stream.value(QStringLiteral("network")).toString().toLower();
    if (network.isEmpty())
        network = QStringLiteral("tcp");
    if (network == QStringLiteral("tcp") || network == QStringLiteral("raw")) {
        const QString headerType = stream.value(QStringLiteral("tcpSettings"))
                                       .toObject()
                                       .value(QStringLiteral("header"))
                                       .toObject()
                                       .value(QStringLiteral("type"))
                                       .toString();
        if (headerType == QStringLiteral("http")) {
            if (warnings) {
                warnings->append(QStringLiteral(
                    "TCP HTTP header obfuscation is not supported; the connection may not work"));
            }
        }
        return {};
    }
    if (network == QStringLiteral("ws")) {
        const QJsonObject ws = stream.value(QStringLiteral("wsSettings")).toObject();
        const QString path = ws.value(QStringLiteral("path")).toString();
        QJsonObject result{{QStringLiteral("type"), QStringLiteral("ws")},
                           {QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path}};
        QString host = hostHeader(ws.value(QStringLiteral("headers")).toObject().value(QStringLiteral("Host")));
        if (host.isEmpty())
            host = hostHeader(ws.value(QStringLiteral("host")));
        addIfNotEmpty(result, QStringLiteral("host"), host);
        return result;
    }
    if (network == QStringLiteral("grpc")) {
        const QJsonObject grpc = stream.value(QStringLiteral("grpcSettings")).toObject();
        QString serviceName = grpc.value(QStringLiteral("serviceName")).toString();
        if (serviceName.isEmpty())
            serviceName = stream.value(QStringLiteral("grpcSettings")).toObject().value(QStringLiteral("service_name")).toString();
        return QJsonObject{{QStringLiteral("type"), QStringLiteral("grpc")},
                           {QStringLiteral("serviceName"), serviceName}};
    }
    if (network == QStringLiteral("http") || network == QStringLiteral("h2")) {
        const QJsonObject http = stream.value(QStringLiteral("httpSettings")).toObject();
        const QString path = http.value(QStringLiteral("path")).toString();
        QJsonObject result{{QStringLiteral("type"), QStringLiteral("http")},
                           {QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path}};
        const QStringList hosts = jsonStringList(http.value(QStringLiteral("host")));
        if (!hosts.isEmpty())
            result.insert(QStringLiteral("host"), hosts.join(QLatin1Char(',')));
        return result;
    }
    if (network == QStringLiteral("httpupgrade")) {
        const QJsonObject upgrade = stream.value(QStringLiteral("httpupgradeSettings")).toObject();
        const QString path = upgrade.value(QStringLiteral("path")).toString();
        QJsonObject result{{QStringLiteral("type"), QStringLiteral("httpupgrade")},
                           {QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path}};
        addIfNotEmpty(result, QStringLiteral("host"), upgrade.value(QStringLiteral("host")).toString());
        return result;
    }
    if (warnings)
        warnings->append(QStringLiteral("transport '%1' is not supported").arg(network));
    return {{QStringLiteral("type"), network}};
}

OutboundParse parseXrayOutbound(const QJsonObject& out)
{
    OutboundParse parsed;
    QStringList warnings;
    const QString protocol = out.value(QStringLiteral("protocol")).toString().toLower();
    if (protocol.isEmpty()) {
        parsed.warnings.append(QStringLiteral("outbound has no protocol"));
        return parsed;
    }
    static const QSet<QString> infra = {
        QStringLiteral("freedom"), QStringLiteral("blackhole"), QStringLiteral("block"),
        QStringLiteral("dns"), QStringLiteral("loopback"), QStringLiteral("direct")};
    if (infra.contains(protocol)) {
        parsed.infra = true;
        return parsed;
    }

    const QJsonObject settings = out.value(QStringLiteral("settings")).toObject();
    const QJsonObject stream = out.value(QStringLiteral("streamSettings")).toObject();
    auto firstObject = [](const QJsonValue& value) -> QJsonObject {
        const QJsonArray array = value.toArray();
        return array.isEmpty() ? QJsonObject() : array.first().toObject();
    };
    auto firstServer = [&settings, &firstObject]() -> QJsonObject {
        const QJsonObject server = firstObject(settings.value(QStringLiteral("servers")));
        return server.isEmpty() ? settings : server;
    };

    Connection connection;
    QJsonObject config;
    QJsonObject secrets;

    if (protocol == QStringLiteral("vless") || protocol == QStringLiteral("vmess")) {
        QJsonObject endpoint = firstObject(settings.value(QStringLiteral("vnext")));
        if (endpoint.isEmpty())
            endpoint = settings;
        QJsonObject user = firstObject(endpoint.value(QStringLiteral("users")));
        if (user.isEmpty())
            user = endpoint;
        const QString server = endpoint.value(QStringLiteral("address")).toString();
        const int port = jsonInt(endpoint.value(QStringLiteral("port")));
        const QString uuid = user.value(QStringLiteral("id")).toString();
        if (server.isEmpty() || port <= 0 || uuid.isEmpty()) {
            parsed.warnings.append(
                QStringLiteral("%1 outbound is missing address, port or id").arg(protocol));
            return parsed;
        }
        config.insert(QStringLiteral("server"), server);
        config.insert(QStringLiteral("port"), port);
        secrets.insert(QStringLiteral("uuid"), uuid);
        const QJsonObject tls = importXrayTls(stream, &warnings);
        config.insert(QStringLiteral("tls"), tls);
        const QJsonObject transport = importXrayTransport(stream, &warnings);
        if (!transport.isEmpty())
            config.insert(QStringLiteral("transport"), transport);
        if (protocol == QStringLiteral("vless")) {
            const QString flow = user.value(QStringLiteral("flow")).toString();
            if (!flow.isEmpty() && flow != QStringLiteral("none"))
                config.insert(QStringLiteral("flow"), flow);
            const QString encryption = user.value(QStringLiteral("encryption")).toString();
            if (!encryption.isEmpty() && encryption != QStringLiteral("none")) {
                warnings.append(QStringLiteral(
                    "VLESS encryption '%1' is not supported; the connection may not work")
                                    .arg(encryption));
            }
            const bool reality = tls.value(QStringLiteral("reality")).toObject().value(QStringLiteral("enabled")).toBool(false);
            config.insert(QStringLiteral("security"),
                          reality ? QStringLiteral("reality")
                                  : (tls.value(QStringLiteral("enabled")).toBool(false)
                                         ? QStringLiteral("tls")
                                         : QStringLiteral("none")));
            connection.type = ConnectionType::Vless;
        } else {
            QString cipher = user.value(QStringLiteral("security")).toString();
            if (cipher.isEmpty())
                cipher = QStringLiteral("auto");
            config.insert(QStringLiteral("cipher"), cipher);
            int alterId = jsonInt(user.value(QStringLiteral("alterId")));
            if (alterId == 0)
                alterId = jsonInt(user.value(QStringLiteral("aid")));
            config.insert(QStringLiteral("alterId"), alterId);
            connection.type = ConnectionType::Vmess;
        }
    } else if (protocol == QStringLiteral("trojan")) {
        const QJsonObject server = firstServer();
        const QString address = server.value(QStringLiteral("address")).toString();
        const int port = jsonInt(server.value(QStringLiteral("port")));
        const QString password = server.value(QStringLiteral("password")).toString();
        if (address.isEmpty() || port <= 0 || password.isEmpty()) {
            parsed.warnings.append(
                QStringLiteral("trojan outbound is missing address, port or password"));
            return parsed;
        }
        config.insert(QStringLiteral("server"), address);
        config.insert(QStringLiteral("port"), port);
        secrets.insert(QStringLiteral("password"), password);
        config.insert(QStringLiteral("tls"), importXrayTls(stream, &warnings));
        const QJsonObject transport = importXrayTransport(stream, &warnings);
        if (!transport.isEmpty())
            config.insert(QStringLiteral("transport"), transport);
        connection.type = ConnectionType::Trojan;
    } else if (protocol == QStringLiteral("shadowsocks")) {
        const QJsonObject server = firstServer();
        const QString address = server.value(QStringLiteral("address")).toString();
        const int port = jsonInt(server.value(QStringLiteral("port")));
        const QString method = server.value(QStringLiteral("method")).toString();
        const QString password = server.value(QStringLiteral("password")).toString();
        if (address.isEmpty() || port <= 0 || method.isEmpty() || password.isEmpty()) {
            parsed.warnings.append(
                QStringLiteral("shadowsocks outbound is missing address, port, method or password"));
            return parsed;
        }
        config.insert(QStringLiteral("server"), address);
        config.insert(QStringLiteral("port"), port);
        config.insert(QStringLiteral("method"), method);
        secrets.insert(QStringLiteral("password"), password);
        connection.type = ConnectionType::Shadowsocks;
    } else {
        parsed.warnings.append(
            QStringLiteral("unsupported Xray outbound protocol '%1'").arg(protocol));
        return parsed;
    }

    connection.config = config;
    connection.secrets = secrets;
    connection.warnings = warnings;
    parsed.connection = connection;
    parsed.warnings = warnings;
    parsed.ok = true;
    return parsed;
}

QString outboundTag(const QJsonObject& out)
{
    return out.value(QStringLiteral("tag")).toString().trimmed();
}

void appendOutboundCandidate(const QJsonObject& out,
                             QList<QPair<QString, ImportedConnection>>* candidates,
                             QStringList* warnings, const QString& context)
{
    OutboundParse parsed;
    if (out.contains(QStringLiteral("protocol")) && !out.contains(QStringLiteral("type")))
        parsed = parseXrayOutbound(out);
    else
        parsed = parseSingBoxOutbound(out);
    if (parsed.infra)
        return;
    const QString tag = outboundTag(out);
    if (!parsed.ok) {
        const QString label = tag.isEmpty() ? QString() : QStringLiteral(" '%1'").arg(tag);
        for (const QString& warning : parsed.warnings)
            warnings->append(QStringLiteral("%1%2: %3").arg(context, label, warning));
        return;
    }
    ImportedConnection item;
    item.connection = parsed.connection;
    item.warnings = parsed.warnings;
    item.connection.warnings = parsed.warnings;
    candidates->append({tag, item});
}

// A full configuration (a single sing-box config, a Happ-style custom config or
// an Xray full config) may contain several proxy outbounds. Each one becomes a
// separate connection; selector/urltest/direct/block outbounds stay internal.
void importFullConfig(const QJsonObject& config, const QString& fallbackName,
                      QList<ImportedConnection>* result, QStringList* warnings,
                      int configIndex)
{
    const QString remarks = config.value(QStringLiteral("remarks")).toString().trimmed();
    const QString label = remarks.isEmpty() ? QStringLiteral("config #%1").arg(configIndex)
                                            : QStringLiteral("'%1'").arg(remarks);
    const QJsonArray outbounds = config.value(QStringLiteral("outbounds")).toArray();
    const QJsonArray endpoints = config.value(QStringLiteral("endpoints")).toArray();
    if (outbounds.isEmpty() && endpoints.isEmpty()) {
        warnings->append(QStringLiteral("%1 has no outbounds").arg(label));
        return;
    }

    QList<QPair<QString, ImportedConnection>> candidates;
    for (const QJsonValue& value : outbounds) {
        if (value.isObject())
            appendOutboundCandidate(value.toObject(), &candidates, warnings, label);
    }
    for (const QJsonValue& value : endpoints) {
        if (value.isObject())
            appendOutboundCandidate(value.toObject(), &candidates, warnings, label);
    }
    if (candidates.isEmpty()) {
        warnings->append(QStringLiteral("%1 contains no supported proxy outbounds").arg(label));
        return;
    }

    for (int i = 0; i < candidates.size(); ++i) {
        ImportedConnection item = candidates.at(i).second;
        const QString tag = candidates.at(i).first;
        QString name;
        if (candidates.size() == 1) {
            name = !remarks.isEmpty() ? remarks
                                      : (!tag.isEmpty() ? tag : fallbackName);
        } else {
            name = !tag.isEmpty()
                ? tag
                : (remarks.isEmpty() ? fallbackName : remarks)
                    + QStringLiteral(" #%1").arg(i + 1);
        }
        if (name.trimmed().isEmpty())
            name = connectionTypeDisplay(item.connection.type);
        item.connection.name = name.trimmed();
        result->append(item);
    }
}

QList<ImportedConnection> importJsonBody(const QString& text, const QString& fallbackName,
                                         const QString& idPrefix, QStringList* globalWarnings)
{
    QList<ImportedConnection> result;
    QStringList localWarnings;
    QStringList* warnings = globalWarnings ? globalWarnings : &localWarnings;

    QJsonParseError parseError {};
    const QJsonDocument document = QJsonDocument::fromJson(text.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError) {
        warnings->append(QStringLiteral("invalid JSON at offset %1: %2")
                             .arg(parseError.offset)
                             .arg(parseError.errorString()));
        return result;
    }

    auto importSingleOutbound = [&](const QJsonObject& object) {
        QList<QPair<QString, ImportedConnection>> candidates;
        appendOutboundCandidate(object, &candidates, warnings, QStringLiteral("outbound"));
        if (candidates.isEmpty())
            return;
        ImportedConnection item = candidates.first().second;
        QString name = candidates.first().first;
        if (name.isEmpty())
            name = fallbackName;
        if (name.trimmed().isEmpty())
            name = connectionTypeDisplay(item.connection.type);
        item.connection.name = name.trimmed();
        result.append(item);
    };

    // Outbound objects carry "type" (sing-box) or "protocol" (Xray); a selector
    // outbound also has an "outbounds" field, so the outbound check goes first.
    auto isOutboundObject = [](const QJsonObject& object) {
        return object.contains(QStringLiteral("type")) || object.contains(QStringLiteral("protocol"));
    };
    auto isFullConfig = [](const QJsonObject& object) {
        return object.contains(QStringLiteral("outbounds"))
            || object.contains(QStringLiteral("endpoints"));
    };

    if (document.isObject()) {
        const QJsonObject object = document.object();
        if (isOutboundObject(object))
            importSingleOutbound(object);
        else if (isFullConfig(object))
            importFullConfig(object, fallbackName, &result, warnings, 1);
        else
            warnings->append(QStringLiteral(
                "JSON object is not a sing-box or Xray configuration (no outbounds or type)"));
    } else if (document.isArray()) {
        const QJsonArray array = document.array();
        if (array.isEmpty())
            warnings->append(QStringLiteral("JSON array is empty"));
        int index = 0;
        for (const QJsonValue& value : array) {
            ++index;
            if (value.isObject()) {
                const QJsonObject object = value.toObject();
                if (isOutboundObject(object)) {
                    importSingleOutbound(object);
                } else if (isFullConfig(object)) {
                    importFullConfig(object, fallbackName, &result, warnings, index);
                } else if (object.contains(QStringLiteral("inbounds"))) {
                    warnings->append(QStringLiteral("entry %1: configuration has no outbounds").arg(index));
                } else {
                    warnings->append(QStringLiteral(
                        "entry %1: object is neither a full configuration nor an outbound").arg(index));
                }
            } else if (value.isString()) {
                const QString link = value.toString().trimmed();
                if (!link.contains(QStringLiteral("://"))) {
                    warnings->append(QStringLiteral("entry %1: not a connection link").arg(index));
                    continue;
                }
                try {
                    ImportedConnection imported =
                        ConnectionImporter::importUri(link, fallbackName, QString());
                    imported.connection.id.clear();
                    result.append(imported);
                } catch (const RuleModelError& exception) {
                    warnings->append(QStringLiteral("entry %1: %2").arg(index).arg(exception.message()));
                }
            } else {
                warnings->append(QStringLiteral("entry %1: unsupported JSON value").arg(index));
            }
        }
    }

    QSet<QString> usedIds;
    const int total = result.size();
    for (int i = 0; i < total; ++i) {
        Connection& connection = result[i].connection;
        if (!idPrefix.isEmpty()) {
            connection.id = total > 1 ? QStringLiteral("%1-%2").arg(idPrefix).arg(i + 1)
                                      : idPrefix;
        } else {
            connection.id =
                ConnectionImporter::makeId(connectionTypeId(connection.type), connection.name);
        }
        while (usedIds.contains(connection.id)) {
            connection.id =
                ConnectionImporter::makeId(connectionTypeId(connection.type), connection.name);
        }
        usedIds.insert(connection.id);
    }
    return result;
}

} // namespace

QJsonObject Subscription::toJson() const
{
    QJsonObject object{{QStringLiteral("id"), id},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("url"), url},
                       {QStringLiteral("format"), format},
                       {QStringLiteral("importedCount"), importedCount}};
    if (lastFetched.isValid())
        object.insert(QStringLiteral("lastFetched"), lastFetched.toUTC().toString(Qt::ISODate));
    if (!lastError.isEmpty())
        object.insert(QStringLiteral("lastError"), lastError);
    return object;
}

Subscription Subscription::fromJson(const QJsonObject& object)
{
    Subscription subscription;
    subscription.id = object.value(QStringLiteral("id")).toString();
    subscription.name = object.value(QStringLiteral("name")).toString();
    subscription.url = object.value(QStringLiteral("url")).toString();
    subscription.format = object.value(QStringLiteral("format")).toString(QStringLiteral("auto"));
    subscription.lastFetched = QDateTime::fromString(
        object.value(QStringLiteral("lastFetched")).toString(), Qt::ISODate);
    subscription.lastError = object.value(QStringLiteral("lastError")).toString();
    subscription.importedCount = object.value(QStringLiteral("importedCount")).toInt();
    return subscription;
}

ConnectionImporter::Format ConnectionImporter::detectFormat(const QString& text)
{
    const QString lower = text.toLower();
    if (lower.contains(QStringLiteral("[interface]")) && lower.contains(QStringLiteral("[peer]"))) {
        static const QRegularExpression amnezia(
            QStringLiteral("(?im)^\\s*(jc|jmin|jmax|s1|s2|h1|h2|h3|h4)\\s*="));
        return amnezia.match(text).hasMatch() ? Format::AmneziaWG : Format::WireGuard;
    }
    if (lower.contains(QStringLiteral("<ca>")) || lower.contains(QStringLiteral("<tls-auth>"))
        || lower.contains(QStringLiteral("<tls-crypt>"))
        || QRegularExpression(QStringLiteral("(?im)^\\s*(remote|proto|dev)\\s+\\S+")).match(text).hasMatch())
        return Format::OpenVpn;
    const QString cleaned = stripSubscriptionNoise(text);
    if (looksLikeJsonBody(cleaned))
        return Format::Json;
    if (cleaned.contains(QStringLiteral("://")))
        return Format::UriList;
    QString decoded;
    if (decodeBase64Subscription(cleaned, &decoded))
        return looksLikeJsonBody(decoded) ? Format::Json : Format::UriList;
    return Format::Unknown;
}

QString ConnectionImporter::formatName(Format format)
{
    switch (format) {
    case Format::WireGuard:
        return QStringLiteral("WireGuard");
    case Format::AmneziaWG:
        return QStringLiteral("AmneziaWG");
    case Format::OpenVpn:
        return QStringLiteral("OpenVPN");
    case Format::UriList:
        return QStringLiteral("URI list");
    case Format::Json:
        return QStringLiteral("JSON (sing-box/Xray)");
    case Format::Unknown:
    default:
        return QStringLiteral("Unknown");
    }
}

QString ConnectionImporter::slugify(const QString& value, int maxLength)
{
    QString slug = value.toLower();
    slug.replace(QRegularExpression(QStringLiteral("[^a-z0-9]+")), QStringLiteral("-"));
    while (slug.startsWith(QLatin1Char('-')))
        slug.remove(0, 1);
    while (slug.endsWith(QLatin1Char('-')))
        slug.chop(1);
    if (slug.size() > maxLength)
        slug = slug.left(maxLength);
    while (slug.endsWith(QLatin1Char('-')))
        slug.chop(1);
    return slug;
}

QString ConnectionImporter::makeId(const QString& typeId, const QString& name)
{
    QString base = slugify(name.isEmpty() ? typeId : name);
    if (base.isEmpty())
        base = typeId;
    const QString suffix = QUuid::createUuid().toString(QUuid::WithoutBraces).left(6);
    return base + QStringLiteral("-") + suffix;
}

ImportedConnection ConnectionImporter::importWireGuard(const QString& text, const QString& name,
                                                       const QString& id)
{
    ImportedConnection result;
    Connection connection;
    connection.type = detectFormat(text) == Format::AmneziaWG ? ConnectionType::AmneziaWG
                                                              : ConnectionType::WireGuard;
    connection.name = name.trimmed().isEmpty() ? QStringLiteral("WireGuard") : name.trimmed();
    connection.id = id.isEmpty() ? makeId(connectionTypeId(connection.type), connection.name) : id;

    const QList<IniSection> sections = parseIni(text);
    QJsonObject config;
    QJsonObject secrets;
    QJsonArray peers;
    QStringList addresses;
    QStringList dns;
    QJsonObject amnezia;
    int mtu = 0;
    int listenPort = 0;

    static const QSet<QString> knownInterface = {
        QStringLiteral("privatekey"), QStringLiteral("address"), QStringLiteral("dns"),
        QStringLiteral("mtu"), QStringLiteral("listenport"), QStringLiteral("table"),
        QStringLiteral("preup"), QStringLiteral("postup"), QStringLiteral("predown"),
        QStringLiteral("postdown"), QStringLiteral("saveconfig"), QStringLiteral("fwmark"),
        QStringLiteral("jc"), QStringLiteral("jmin"), QStringLiteral("jmax"),
        QStringLiteral("s1"), QStringLiteral("s2"), QStringLiteral("h1"), QStringLiteral("h2"),
        QStringLiteral("h3"), QStringLiteral("h4")};
    static const QSet<QString> knownPeer = {
        QStringLiteral("publickey"), QStringLiteral("presharedkey"),
        QStringLiteral("allowedips"), QStringLiteral("endpoint"),
        QStringLiteral("persistentkeepalive")};

    QJsonObject presharedKeys;
    bool sawInterface = false;
    bool sawPeer = false;

    for (const IniSection& section : sections) {
        if (section.name == QStringLiteral("interface")) {
            sawInterface = true;
            for (const auto& [rawKey, rawValue] : section.values) {
                const QString value = unquote(rawValue);
                if (rawKey == QStringLiteral("privatekey")) {
                    if (!looksLikeBase64Key(value)) {
                        result.warnings.append(
                            QStringLiteral("PrivateKey is not a 44-character base64 key"));
                    }
                    secrets.insert(QStringLiteral("privateKey"), value);
                } else if (rawKey == QStringLiteral("address")) {
                    addresses = splitList(value);
                } else if (rawKey == QStringLiteral("dns")) {
                    for (const QString& entry : splitList(value)) {
                        if (entry.contains(QLatin1Char(':')) || entry.contains(QLatin1Char('.')))
                            dns.append(entry);
                        else
                            result.warnings.append(
                                QStringLiteral("DNS search domain '%1' is ignored").arg(entry));
                    }
                } else if (rawKey == QStringLiteral("mtu")) {
                    mtu = value.toInt();
                } else if (rawKey == QStringLiteral("listenport")) {
                    listenPort = value.toInt();
                } else if (rawKey == QStringLiteral("jc") || rawKey == QStringLiteral("jmin")
                           || rawKey == QStringLiteral("jmax") || rawKey == QStringLiteral("s1")
                           || rawKey == QStringLiteral("s2") || rawKey == QStringLiteral("h1")
                           || rawKey == QStringLiteral("h2") || rawKey == QStringLiteral("h3")
                           || rawKey == QStringLiteral("h4")) {
                    amnezia.insert(rawKey, value.toInt());
                } else if (!knownInterface.contains(rawKey)) {
                    result.warnings.append(
                        QStringLiteral("interface directive '%1' is ignored").arg(rawKey));
                }
            }
        } else if (section.name == QStringLiteral("peer")) {
            sawPeer = true;
            QJsonObject peer;
            QString publicKey;
            QString preshared;
            for (const auto& [rawKey, rawValue] : section.values) {
                const QString value = unquote(rawValue);
                if (rawKey == QStringLiteral("publickey")) {
                    publicKey = value;
                    peer.insert(QStringLiteral("publicKey"), value);
                } else if (rawKey == QStringLiteral("presharedkey")) {
                    preshared = value;
                } else if (rawKey == QStringLiteral("allowedips")) {
                    peer.insert(QStringLiteral("allowedIps"),
                                QJsonArray::fromStringList(splitList(value)));
                } else if (rawKey == QStringLiteral("endpoint")) {
                    const EndpointParts parts = splitEndpoint(value);
                    peer.insert(QStringLiteral("endpoint"), parts.host);
                    if (parts.port > 0)
                        peer.insert(QStringLiteral("port"), parts.port);
                    else
                        result.warnings.append(
                            QStringLiteral("peer endpoint '%1' has no port").arg(value));
                } else if (rawKey == QStringLiteral("persistentkeepalive")) {
                    peer.insert(QStringLiteral("persistentKeepalive"), value.toInt());
                } else if (!knownPeer.contains(rawKey)) {
                    result.warnings.append(
                        QStringLiteral("peer directive '%1' is ignored").arg(rawKey));
                }
            }
            if (!looksLikeBase64Key(publicKey)) {
                result.warnings.append(
                    QStringLiteral("peer PublicKey is not a 44-character base64 key"));
            }
            if (!preshared.isEmpty())
                presharedKeys.insert(publicKey, preshared);
            if (peer.value(QStringLiteral("endpoint")).toString().isEmpty())
                result.warnings.append(QStringLiteral("peer has no Endpoint; it cannot connect"));
            peers.append(peer);
        }
    }

    if (!sawInterface)
        throw RuleModelError(QStringLiteral("WireGuard profile has no [Interface] section"));
    if (!sawPeer || peers.isEmpty())
        throw RuleModelError(QStringLiteral("WireGuard profile has no [Peer] section"));
    if (!secrets.contains(QStringLiteral("privateKey")))
        throw RuleModelError(QStringLiteral("WireGuard profile has no PrivateKey"));
    if (addresses.isEmpty())
        throw RuleModelError(QStringLiteral("WireGuard profile has no Address"));
    for (const QString& address : addresses) {
        if (!address.contains(QLatin1Char('/')))
            result.warnings.append(
                QStringLiteral("address '%1' has no prefix; /32 or /128 is implied").arg(address));
    }

    config.insert(QStringLiteral("addresses"), QJsonArray::fromStringList(addresses));
    if (!dns.isEmpty())
        config.insert(QStringLiteral("dns"), QJsonArray::fromStringList(dns));
    if (mtu > 0)
        config.insert(QStringLiteral("mtu"), mtu);
    if (listenPort > 0)
        config.insert(QStringLiteral("listenPort"), listenPort);
    config.insert(QStringLiteral("peers"), peers);
    if (!amnezia.isEmpty()) {
        config.insert(QStringLiteral("amnezia"), amnezia);
        result.warnings.append(
            QStringLiteral("AmneziaWG obfuscation is preserved, but the bundled sing-box core "
                           "cannot execute it. Bind an external AmneziaWG adapter in the "
                           "connection editor or use a compatible core."));
    }
    if (!presharedKeys.isEmpty())
        secrets.insert(QStringLiteral("presharedKeys"), presharedKeys);

    connection.config = config;
    connection.secrets = secrets;
    connection.warnings = result.warnings;
    result.connection = connection;
    return result;
}

ImportedConnection ConnectionImporter::importOpenVpn(const QString& text, const QString& name,
                                                     const QString& id)
{
    ImportedConnection result;
    Connection connection;
    connection.type = ConnectionType::OpenVPN;
    connection.name = name.trimmed().isEmpty() ? QStringLiteral("OpenVPN") : name.trimmed();
    connection.id = id.isEmpty() ? makeId(QStringLiteral("openvpn"), connection.name) : id;

    struct Remote {
        QString host;
        int port = 0;
        QString network;
    };
    QList<Remote> remotes;
    QString proto;
    QString topology;
    QString dataCiphersFallback;
    QStringList dataCiphers;
    QString auth;
    QString versionMin;
    QString serverName;
    QString serverNameType;
    QString remoteCertificateTls;
    QString compression;
    QString compressionLzo;
    int fragment = 0;
    int mssFix = 0;
    int mtu = 0;
    bool requiresAuth = false;
    bool remoteRandom = false;
    bool routeNoPull = false;
    QStringList dns;
    QStringList routes;

    QHash<QString, QString> inlineBlocks;
    QString controlWrapType;
    QString controlWrapDirection;
    QString controlWrapBlock;

    auto tokenize = [](const QString& line) {
        QStringList tokens;
        QString current;
        QChar quote;
        for (const QChar ch : line) {
            if (!quote.isNull()) {
                if (ch == quote)
                    quote = QChar();
                else
                    current.append(ch);
            } else if (ch == QLatin1Char('"') || ch == QLatin1Char('\'')) {
                quote = ch;
            } else if (ch.isSpace()) {
                if (!current.isEmpty()) {
                    tokens.append(current);
                    current.clear();
                }
            } else {
                current.append(ch);
            }
        }
        if (!current.isEmpty())
            tokens.append(current);
        return tokens;
    };

    QString pendingBlock;
    QStringList blockLines;
    const QStringList lines = text.split(QLatin1Char('\n'));
    for (const QString& rawLine : lines) {
        QString line = rawLine;
        if (line.endsWith(QLatin1Char('\r')))
            line.chop(1);
        const QString trimmed = line.trimmed();
        if (!pendingBlock.isEmpty()) {
            if (trimmed.compare(QStringLiteral("</") + pendingBlock + QStringLiteral(">"),
                                Qt::CaseInsensitive) == 0) {
                inlineBlocks.insert(pendingBlock.toLower(), blockLines.join(QLatin1Char('\n')));
                pendingBlock.clear();
                blockLines.clear();
            } else {
                blockLines.append(line);
            }
            continue;
        }
        if (trimmed.startsWith(QLatin1Char('<')) && trimmed.endsWith(QLatin1Char('>'))
            && !trimmed.startsWith(QStringLiteral("</"))) {
            pendingBlock = trimmed.mid(1, trimmed.size() - 2).trimmed();
            continue;
        }
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#'))
            || trimmed.startsWith(QLatin1Char(';')))
            continue;

        const QStringList tokens = tokenize(trimmed);
        if (tokens.isEmpty())
            continue;
        const QString directive = tokens.first().toLower();
        auto arg = [&tokens](int index) {
            return index < tokens.size() ? tokens.at(index) : QString();
        };

        if (directive == QStringLiteral("remote")) {
            Remote remote;
            remote.host = arg(1);
            remote.port = arg(2).toInt();
            remote.network = arg(3).toLower();
            if (remote.port <= 0)
                remote.port = 1194;
            if (!remote.host.isEmpty())
                remotes.append(remote);
        } else if (directive == QStringLiteral("proto")) {
            proto = arg(1).toLower();
            if (proto == QStringLiteral("tcp-client") || proto == QStringLiteral("tcp4-client")
                || proto == QStringLiteral("tcp6-client"))
                proto = QStringLiteral("tcp");
        } else if (directive == QStringLiteral("topology")) {
            topology = arg(1).toLower();
        } else if (directive == QStringLiteral("cipher")) {
            dataCiphersFallback = arg(1);
        } else if (directive == QStringLiteral("data-ciphers")) {
            dataCiphers = arg(1).split(QLatin1Char(':'), Qt::SkipEmptyParts);
        } else if (directive == QStringLiteral("auth")) {
            auth = arg(1).toUpper();
        } else if (directive == QStringLiteral("tls-version-min")) {
            versionMin = arg(1);
        } else if (directive == QStringLiteral("verify-x509-name")) {
            serverName = arg(1);
            if (!arg(2).isEmpty())
                serverNameType = arg(2).toLower();
        } else if (directive == QStringLiteral("remote-cert-tls")) {
            remoteCertificateTls = arg(1).toLower();
        } else if (directive == QStringLiteral("compression") || directive == QStringLiteral("compress")) {
            compression = arg(1).toLower();
        } else if (directive == QStringLiteral("comp-lzo")) {
            compressionLzo = arg(1).isEmpty() ? QStringLiteral("yes") : arg(1).toLower();
        } else if (directive == QStringLiteral("fragment")) {
            fragment = arg(1).toInt();
        } else if (directive == QStringLiteral("mssfix")) {
            mssFix = arg(1).toInt();
        } else if (directive == QStringLiteral("tun-mtu") || directive == QStringLiteral("mtu")) {
            mtu = arg(1).toInt();
        } else if (directive == QStringLiteral("auth-user-pass")) {
            requiresAuth = true;
        } else if (directive == QStringLiteral("remote-random")) {
            remoteRandom = true;
        } else if (directive == QStringLiteral("route-nopull")) {
            routeNoPull = true;
        } else if (directive == QStringLiteral("tls-auth")) {
            controlWrapType = QStringLiteral("tls_auth");
            controlWrapBlock = QStringLiteral("tls-auth");
            if (!arg(1).isEmpty())
                result.warnings.append(
                    QStringLiteral("tls-auth file '%1' is not embedded; use an inline block")
                        .arg(arg(1)));
            if (!arg(2).isEmpty())
                controlWrapDirection = arg(2).toLower();
        } else if (directive == QStringLiteral("tls-crypt")) {
            controlWrapType = QStringLiteral("tls_crypt");
            controlWrapBlock = QStringLiteral("tls-crypt");
            if (!arg(1).isEmpty())
                result.warnings.append(
                    QStringLiteral("tls-crypt file '%1' is not embedded; use an inline block")
                        .arg(arg(1)));
        } else if (directive == QStringLiteral("tls-crypt-v2")) {
            controlWrapType = QStringLiteral("tls_crypt_v2");
            controlWrapBlock = QStringLiteral("tls-crypt-v2");
            if (!arg(1).isEmpty())
                result.warnings.append(
                    QStringLiteral("tls-crypt-v2 file '%1' is not embedded; use an inline block")
                        .arg(arg(1)));
        } else if (directive == QStringLiteral("key-direction")) {
            controlWrapDirection = arg(1).toLower();
        } else if (directive == QStringLiteral("dhcp-option") && arg(1).toUpper() == QStringLiteral("DNS")) {
            dns.append(arg(2));
        } else if (directive == QStringLiteral("route")) {
            routes.append(arg(1) + (arg(2).isEmpty() ? QString() : QStringLiteral("/") + arg(2)));
        } else if (directive == QStringLiteral("ca") || directive == QStringLiteral("cert")
                   || directive == QStringLiteral("key") || directive == QStringLiteral("crl-verify")) {
            if (!inlineBlocks.contains(directive))
                result.warnings.append(
                    QStringLiteral("'%1 %2' references an external file; use an inline profile")
                        .arg(directive, arg(1)));
        } else if (directive == QStringLiteral("dev") || directive == QStringLiteral("dev-type")
                   || directive == QStringLiteral("nobind") || directive == QStringLiteral("persist-key")
                   || directive == QStringLiteral("persist-tun") || directive == QStringLiteral("verb")
                   || directive == QStringLiteral("mute") || directive == QStringLiteral("resolv-retry")
                   || directive == QStringLiteral("redirect-gateway")
                   || directive == QStringLiteral("block-outside-dns")
                   || directive == QStringLiteral("sndbuf") || directive == QStringLiteral("rcvbuf")
                   || directive == QStringLiteral("ping") || directive == QStringLiteral("ping-restart")
                   || directive == QStringLiteral("reneg-sec") || directive == QStringLiteral("nice")
                   || directive == QStringLiteral("explicit-exit-notify")
                   || directive == QStringLiteral("setenv") || directive == QStringLiteral("pull")
                   || directive == QStringLiteral("client") || directive == QStringLiteral("tls-client")) {
            // Accepted and either irrelevant for sing-box or handled by the TUN.
        } else {
            result.warnings.append(QStringLiteral("directive '%1' is not mapped").arg(directive));
        }
    }

    // Inline profiles often embed only the <tls-crypt>/<tls-auth> block without
    // an explicit directive, so infer the wrapping type from the block itself.
    if (controlWrapType.isEmpty()) {
        const QList<QPair<QString, QString>> candidates = {
            {QStringLiteral("tls-crypt-v2"), QStringLiteral("tls_crypt_v2")},
            {QStringLiteral("tls-crypt"), QStringLiteral("tls_crypt")},
            {QStringLiteral("tls-auth"), QStringLiteral("tls_auth")}};
        for (const auto& candidate : candidates) {
            if (!inlineBlocks.contains(candidate.first))
                continue;
            controlWrapBlock = candidate.first;
            controlWrapType = candidate.second;
            break;
        }
    }

    if (remotes.isEmpty())
        throw RuleModelError(QStringLiteral("OpenVPN profile has no 'remote' directive"));
    if (remotes.size() > 1)
        result.warnings.append(QStringLiteral("%1 remote servers are kept as failover servers")
                                   .arg(remotes.size()));

    QString network = proto;
    if (network.isEmpty())
        network = remotes.first().network;
    if (network.isEmpty())
        network = QStringLiteral("udp");
    if (network.startsWith(QStringLiteral("tcp")))
        network = QStringLiteral("tcp");
    if (network != QStringLiteral("udp") && network != QStringLiteral("tcp"))
        network = QStringLiteral("udp");

    QJsonObject config;
    config.insert(QStringLiteral("mode"), QStringLiteral("tls"));
    config.insert(QStringLiteral("server"), remotes.first().host);
    config.insert(QStringLiteral("port"), remotes.first().port);
    config.insert(QStringLiteral("network"), network);
    if (remotes.size() > 1) {
        QJsonArray servers;
        for (const Remote& remote : remotes) {
            QJsonObject entry{{QStringLiteral("server"), remote.host},
                              {QStringLiteral("port"), remote.port}};
            if (!remote.network.isEmpty())
                entry.insert(QStringLiteral("network"),
                             remote.network.startsWith(QStringLiteral("tcp")) ? QStringLiteral("tcp")
                                                                             : QStringLiteral("udp"));
            servers.append(entry);
        }
        config.insert(QStringLiteral("servers"), servers);
    }
    if (remoteRandom)
        config.insert(QStringLiteral("remoteRandom"), true);
    if (!topology.isEmpty())
        config.insert(QStringLiteral("topology"), topology);
    if (!dataCiphers.isEmpty())
        config.insert(QStringLiteral("dataCiphers"), QJsonArray::fromStringList(dataCiphers));
    if (!dataCiphersFallback.isEmpty())
        config.insert(QStringLiteral("dataCiphersFallback"), dataCiphersFallback);
    if (!auth.isEmpty())
        config.insert(QStringLiteral("auth"), auth);
    if (!compression.isEmpty())
        config.insert(QStringLiteral("compression"), compression);
    if (!compressionLzo.isEmpty())
        config.insert(QStringLiteral("compressionLzo"), compressionLzo);
    if (fragment > 0)
        config.insert(QStringLiteral("fragment"), fragment);
    if (mssFix > 0)
        config.insert(QStringLiteral("mssFix"), mssFix);
    if (mtu > 0)
        config.insert(QStringLiteral("mtu"), mtu);
    if (requiresAuth)
        config.insert(QStringLiteral("requiresAuth"), true);
    if (routeNoPull)
        config.insert(QStringLiteral("routeNoPull"), true);
    if (!dns.isEmpty())
        config.insert(QStringLiteral("dns"), QJsonArray::fromStringList(dns));
    if (!routes.isEmpty())
        config.insert(QStringLiteral("routes"), QJsonArray::fromStringList(routes));

    QJsonObject tls;
    if (!serverName.isEmpty()) {
        tls.insert(QStringLiteral("serverName"), serverName);
        tls.insert(QStringLiteral("serverNameType"),
                   serverNameType.isEmpty() ? QStringLiteral("name") : serverNameType);
    }
    if (!versionMin.isEmpty())
        tls.insert(QStringLiteral("versionMin"), versionMin);
    if (!remoteCertificateTls.isEmpty())
        tls.insert(QStringLiteral("remoteCertificateTls"), remoteCertificateTls);
    if (inlineBlocks.contains(QStringLiteral("ca")))
        tls.insert(QStringLiteral("ca"), inlineBlocks.value(QStringLiteral("ca")));
    if (inlineBlocks.contains(QStringLiteral("cert")))
        tls.insert(QStringLiteral("clientCertificate"), inlineBlocks.value(QStringLiteral("cert")));
    config.insert(QStringLiteral("tls"), tls);

    QJsonObject secrets;
    if (inlineBlocks.contains(QStringLiteral("key")))
        secrets.insert(QStringLiteral("clientKey"), inlineBlocks.value(QStringLiteral("key")));
    if (!controlWrapType.isEmpty()) {
        QJsonObject wrap{{QStringLiteral("type"), controlWrapType}};
        if (inlineBlocks.contains(controlWrapBlock))
            secrets.insert(QStringLiteral("controlWrapKey"),
                           inlineBlocks.value(controlWrapBlock));
        else
            result.warnings.append(
                QStringLiteral("control channel wrapping key is not embedded; "
                               "use an inline <%1> block").arg(controlWrapBlock));
        if (!controlWrapDirection.isEmpty())
            wrap.insert(QStringLiteral("direction"), controlWrapDirection);
        config.insert(QStringLiteral("controlWrap"), wrap);
    }

    if (!tls.contains(QStringLiteral("ca")) && !tls.contains(QStringLiteral("peerFingerprint")))
        result.warnings.append(
            QStringLiteral("OpenVPN profile has no inline CA certificate or peer fingerprint; "
                           "the connection cannot be generated until one is added"));
    if (inlineBlocks.contains(QStringLiteral("key"))
        && !inlineBlocks.contains(QStringLiteral("cert")))
        result.warnings.append(
            QStringLiteral("client key is present but client certificate is missing"));

    connection.config = config;
    connection.secrets = secrets;
    connection.warnings = result.warnings;
    result.connection = connection;
    return result;
}

ImportedConnection ConnectionImporter::importUri(const QString& uri, const QString& fallbackName,
                                                 const QString& id)
{
    const QString text = uri.trimmed();
    const int schemeEnd = text.indexOf(QStringLiteral("://"));
    if (schemeEnd <= 0)
        throw RuleModelError(QStringLiteral("not a connection URI: %1").arg(text.left(32)));
    if (SubscriptionCompat::isPlaceholderUri(text))
        throw RuleModelError(QStringLiteral("placeholder server address from subscription provider"));

    const QString scheme = text.left(schemeEnd).toLower();
    ImportedConnection result;
    Connection connection;
    QString displayName;

    if (scheme == QStringLiteral("vmess")) {
        connection.type = ConnectionType::Vmess;
        QString body = text.mid(schemeEnd + 3);
        const int hash = body.indexOf(QLatin1Char('#'));
        if (hash >= 0) {
            displayName = percentDecode(body.mid(hash + 1));
            body = body.left(hash);
        }
        QJsonObject vmess;
        bool decodedOk = false;
        const QString decoded = decodeBase64Text(body, &decodedOk);
        if (decodedOk && decoded.trimmed().startsWith(QLatin1Char('{'))) {
            const QJsonDocument document = QJsonDocument::fromJson(decoded.toUtf8());
            if (!document.isObject())
                throw RuleModelError(QStringLiteral("vmess URI has invalid JSON"));
            vmess = document.object();
        } else {
            const QUrl url(text);
            if (url.host().isEmpty())
                throw RuleModelError(QStringLiteral("vmess URI is neither base64 JSON nor a URL"));
            vmess = {{QStringLiteral("add"), url.host()},
                     {QStringLiteral("port"), url.port()},
                     {QStringLiteral("id"), url.userName()},
                     {QStringLiteral("net"), QUrlQuery(url).queryItemValue(QStringLiteral("type"))},
                     {QStringLiteral("tls"), QUrlQuery(url).queryItemValue(QStringLiteral("security"))},
                     {QStringLiteral("sni"), QUrlQuery(url).queryItemValue(QStringLiteral("sni"))},
                     {QStringLiteral("path"), QUrlQuery(url).queryItemValue(QStringLiteral("path"))},
                     {QStringLiteral("host"), QUrlQuery(url).queryItemValue(QStringLiteral("host"))}};
        }
        const QString server = vmess.value(QStringLiteral("add")).toString();
        const int port = jsonInt(vmess.value(QStringLiteral("port")));
        const QString uuid = vmess.value(QStringLiteral("id")).toString();
        if (server.isEmpty() || port <= 0 || uuid.isEmpty())
            throw RuleModelError(QStringLiteral("vmess URI is missing add/port/id"));
        if (displayName.trimmed().isEmpty())
            displayName = vmess.value(QStringLiteral("ps")).toString();
        if (displayName.trimmed().isEmpty())
            displayName = server;
        if (displayName.trimmed().isEmpty())
            displayName = fallbackName;

        const QString network = vmess.value(QStringLiteral("net")).toString(QStringLiteral("tcp"));
        const QString security = vmess.value(QStringLiteral("tls")).toString();
        QJsonObject config{{QStringLiteral("server"), server},
                           {QStringLiteral("port"), port},
                           {QStringLiteral("alterId"), jsonInt(vmess.value(QStringLiteral("aid")))},
                           {QStringLiteral("cipher"),
                            vmess.value(QStringLiteral("scy")).toString(QStringLiteral("auto"))}};
        QJsonObject tls = tlsObject(security == QStringLiteral("tls"));
        addIfNotEmpty(tls, QStringLiteral("serverName"), vmess.value(QStringLiteral("sni")).toString());
        if (!tls.value(QStringLiteral("serverName")).toString().isEmpty()) {
            const QString fingerprint = vmess.value(QStringLiteral("fp")).toString();
            if (!fingerprint.isEmpty())
                tls.insert(QStringLiteral("utls"),
                           QJsonObject{{QStringLiteral("enabled"), true},
                                       {QStringLiteral("fingerprint"), fingerprint}});
        }
        config.insert(QStringLiteral("tls"), tls);
        if (network != QStringLiteral("tcp")) {
            QJsonObject transport{{QStringLiteral("type"), network}};
            const QString path = vmess.value(QStringLiteral("path")).toString();
            const QString host = vmess.value(QStringLiteral("host")).toString();
            if (network == QStringLiteral("ws") || network == QStringLiteral("httpupgrade")) {
                transport.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
                addIfNotEmpty(transport, QStringLiteral("host"), host);
            } else if (network == QStringLiteral("grpc")) {
                transport.insert(QStringLiteral("serviceName"), path);
            } else if (network == QStringLiteral("h2") || network == QStringLiteral("http")) {
                transport.insert(QStringLiteral("type"), QStringLiteral("http"));
                transport.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
                if (!host.isEmpty())
                    transport.insert(QStringLiteral("host"),
                                     QJsonArray::fromStringList(host.split(QLatin1Char(','))));
            }
            config.insert(QStringLiteral("transport"), transport);
        }
        connection.config = config;
        connection.secrets = {{QStringLiteral("uuid"), uuid}};
    } else if (scheme == QStringLiteral("vless") || scheme == QStringLiteral("trojan")) {
        connection.type = scheme == QStringLiteral("vless") ? ConnectionType::Vless
                                                           : ConnectionType::Trojan;
        const QUrl url(text);
        if (!url.isValid() || url.host().isEmpty() || url.port() <= 0)
            throw RuleModelError(QStringLiteral("%1 URI has no host or port").arg(scheme));
        const QUrlQuery query(url);
        const QString security = query.queryItemValue(QStringLiteral("security"),
                                                      QUrl::FullyDecoded).toLower();
        QString transportType = query.queryItemValue(QStringLiteral("type"), QUrl::FullyDecoded);
        if (transportType.isEmpty())
            transportType = QStringLiteral("tcp");
        const QString credential = percentDecode(url.userName());
        if (credential.isEmpty())
            throw RuleModelError(QStringLiteral("%1 URI has no credential").arg(scheme));

        QJsonObject config{{QStringLiteral("server"), url.host()},
                           {QStringLiteral("port"), url.port()},
                           {QStringLiteral("security"), security.isEmpty() ? QStringLiteral("none")
                                                                           : security},
                           {QStringLiteral("tls"), buildTls(query, security, result.warnings)},
                           {QStringLiteral("transport"),
                            buildTransport(query, transportType, result.warnings)}};
        if (scheme == QStringLiteral("vless")) {
            const QString flow = query.queryItemValue(QStringLiteral("flow"), QUrl::FullyDecoded);
            if (!flow.isEmpty())
                config.insert(QStringLiteral("flow"), flow);
            const QString encryption = query.queryItemValue(QStringLiteral("encryption"),
                                                            QUrl::FullyDecoded);
            if (!encryption.isEmpty() && encryption != QStringLiteral("none"))
                result.warnings.append(
                    QStringLiteral("VLESS encryption '%1' is not 'none'").arg(encryption));
            connection.secrets = {{QStringLiteral("uuid"), credential}};
        } else {
            connection.secrets = {{QStringLiteral("password"), credential}};
        }
        if (displayName.trimmed().isEmpty())
            displayName = fallbackNameFromUrl(
                url, fallbackName.trimmed().isEmpty() ? url.host() : fallbackName);
        connection.config = config;
    } else if (scheme == QStringLiteral("ss")) {
        connection.type = ConnectionType::Shadowsocks;
        QString body = text.mid(schemeEnd + 3);
        QString fragment;
        const int hash = body.indexOf(QLatin1Char('#'));
        if (hash >= 0) {
            fragment = percentDecode(body.mid(hash + 1));
            body = body.left(hash);
        }
        QString queryText;
        const int question = body.indexOf(QLatin1Char('?'));
        if (question >= 0) {
            queryText = body.mid(question + 1);
            body = body.left(question);
        }
        QString method;
        QString password;
        QString server;
        int port = 0;
        if (body.contains(QLatin1Char('@'))) {
            const int at = body.lastIndexOf(QLatin1Char('@'));
            QString userInfo = body.left(at);
            const QString hostPart = body.mid(at + 1);
            bool ok = false;
            const QString decoded = decodeBase64Text(userInfo, &ok);
            if (ok && decoded.contains(QLatin1Char(':')))
                userInfo = decoded;
            const int colon = userInfo.indexOf(QLatin1Char(':'));
            if (colon <= 0)
                throw RuleModelError(QStringLiteral("ss URI has no method:password"));
            method = percentDecode(userInfo.left(colon));
            password = percentDecode(userInfo.mid(colon + 1));
            const EndpointParts parts = splitEndpoint(hostPart);
            server = parts.host;
            port = parts.port;
        } else {
            bool ok = false;
            const QString decoded = decodeBase64Text(body, &ok);
            if (!ok)
                throw RuleModelError(QStringLiteral("ss URI has invalid base64 payload"));
            const int at = decoded.lastIndexOf(QLatin1Char('@'));
            if (at <= 0)
                throw RuleModelError(QStringLiteral("ss URI payload has no '@'"));
            const QString credentials = decoded.left(at);
            const int colon = credentials.indexOf(QLatin1Char(':'));
            if (colon <= 0)
                throw RuleModelError(QStringLiteral("ss URI has no method:password"));
            method = credentials.left(colon);
            password = credentials.mid(colon + 1);
            const EndpointParts parts = splitEndpoint(decoded.mid(at + 1));
            server = parts.host;
            port = parts.port;
        }
        if (server.isEmpty() || port <= 0 || method.isEmpty())
            throw RuleModelError(QStringLiteral("ss URI is missing server, port or method"));
        const QUrlQuery query(queryText);
        if (query.hasQueryItem(QStringLiteral("plugin")))
            result.warnings.append(QStringLiteral("Shadowsocks plugins are not supported in 1.0"));
        connection.config = {{QStringLiteral("server"), server},
                             {QStringLiteral("port"), port},
                             {QStringLiteral("method"), method}};
        connection.secrets = {{QStringLiteral("password"), password}};
        if (displayName.trimmed().isEmpty()) {
            if (!fragment.trimmed().isEmpty())
                displayName = fragment.trimmed();
            else
                displayName = fallbackName.trimmed().isEmpty() ? server : fallbackName;
        }
    } else if (scheme == QStringLiteral("hysteria2") || scheme == QStringLiteral("hy2")) {
        connection.type = ConnectionType::Hysteria2;
        const QUrl url(text);
        if (!url.isValid() || url.host().isEmpty() || url.port() <= 0)
            throw RuleModelError(QStringLiteral("%1 URI has no host or port").arg(scheme));
        const QUrlQuery query(url);
        QString auth = percentDecode(url.userName());
        if (!url.password().isEmpty())
            auth += QLatin1Char(':') + percentDecode(url.password());
        if (auth.isEmpty())
            throw RuleModelError(QStringLiteral("%1 URI has no auth password").arg(scheme));
        QJsonObject tls{{QStringLiteral("enabled"), true}};
        const QString sni = query.queryItemValue(QStringLiteral("sni"), QUrl::FullyDecoded);
        if (!sni.isEmpty())
            tls.insert(QStringLiteral("serverName"), sni);
        const QString insecure =
            query.queryItemValue(QStringLiteral("insecure"), QUrl::FullyDecoded).toLower();
        if (insecure == QStringLiteral("1") || insecure == QStringLiteral("true"))
            tls.insert(QStringLiteral("insecure"), true);
        const QString alpn = query.queryItemValue(QStringLiteral("alpn"), QUrl::FullyDecoded);
        if (!alpn.isEmpty()) {
            tls.insert(QStringLiteral("alpn"),
                       QJsonArray::fromStringList(alpn.split(QLatin1Char(','), Qt::SkipEmptyParts)));
        }
        QJsonObject config{{QStringLiteral("server"), url.host()},
                           {QStringLiteral("port"), url.port()},
                           {QStringLiteral("tls"), tls}};
        QString obfsPassword;
        const QString obfs = query.queryItemValue(QStringLiteral("obfs"), QUrl::FullyDecoded);
        if (!obfs.isEmpty()) {
            config.insert(QStringLiteral("obfs"), QJsonObject{{QStringLiteral("type"), obfs}});
            obfsPassword = query.queryItemValue(QStringLiteral("obfs-password"), QUrl::FullyDecoded);
        }
        if (query.hasQueryItem(QStringLiteral("mport"))) {
            result.warnings.append(QStringLiteral(
                "Hysteria2 port hopping (mport) is not supported; using the URL port"));
        }
        auto addMbps = [&query, &config](const QString& key, const QString& primary,
                                         const QString& alias) {
            QString value = query.queryItemValue(primary, QUrl::FullyDecoded);
            if (value.isEmpty())
                value = query.queryItemValue(alias, QUrl::FullyDecoded);
            bool okNumber = false;
            const int number = value.toInt(&okNumber);
            if (okNumber && number > 0)
                config.insert(key, number);
        };
        addMbps(QStringLiteral("upMbps"), QStringLiteral("upmbps"), QStringLiteral("up"));
        addMbps(QStringLiteral("downMbps"), QStringLiteral("downmbps"), QStringLiteral("down"));
        connection.config = config;
        connection.secrets = {{QStringLiteral("password"), auth}};
        if (!obfsPassword.isEmpty())
            connection.secrets.insert(QStringLiteral("obfsPassword"), obfsPassword);
        if (displayName.trimmed().isEmpty())
            displayName = fallbackNameFromUrl(
                url, fallbackName.trimmed().isEmpty() ? url.host() : fallbackName);
    } else {
        throw RuleModelError(QStringLiteral("unsupported URI scheme '%1'").arg(scheme));
    }

    connection.name = displayName.trimmed().isEmpty() ? connectionTypeDisplay(connection.type)
                                                      : displayName.trimmed();
    connection.id = id.isEmpty() ? makeId(connectionTypeId(connection.type), connection.name) : id;
    connection.warnings = result.warnings;
    result.connection = connection;
    return result;
}

QList<ImportedConnection> ConnectionImporter::importText(const QString& text,
                                                         const QString& name,
                                                         const QString& idPrefix,
                                                         QStringList* globalWarnings)
{
    QList<ImportedConnection> result;
    const Format format = detectFormat(text);
    if (format == Format::WireGuard || format == Format::AmneziaWG) {
        result.append(importWireGuard(text, name, idPrefix));
        return result;
    }
    if (format == Format::OpenVpn) {
        result.append(importOpenVpn(text, name, idPrefix));
        return result;
    }

    QString decodeError;
    const QString body = decodeSubscription(text, &decodeError);
    if (body.isEmpty()) {
        if (globalWarnings)
            globalWarnings->append(decodeError);
        return result;
    }
    if (SubscriptionCompat::isProviderMessage(body)) {
        if (globalWarnings)
            globalWarnings->append(QStringLiteral("subscription provider returned a limit/notice instead of servers"));
        return result;
    }
    if (format == Format::Json || looksLikeJsonBody(body))
        return importJsonBody(body, name, idPrefix, globalWarnings);
    if (format != Format::UriList) {
        if (globalWarnings)
            globalWarnings->append(QStringLiteral("unknown connection format"));
        return result;
    }

    const QStringList uris = splitUriList(body);
    int index = 0;
    QSet<QString> usedIds;
    for (const QString& uri : uris) {
        ++index;
        try {
            QString id;
            if (!idPrefix.isEmpty() && uris.size() > 1)
                id = idPrefix + QStringLiteral("-") + QString::number(index);
            else
                id = idPrefix;
            ImportedConnection imported = importUri(uri, name, id);
            while (usedIds.contains(imported.connection.id))
                imported.connection.id = makeId(connectionTypeId(imported.connection.type),
                                                imported.connection.name);
            usedIds.insert(imported.connection.id);
            result.append(imported);
        } catch (const RuleModelError& exception) {
            if (globalWarnings)
                globalWarnings->append(QStringLiteral("entry %1: %2").arg(index).arg(exception.message()));
        }
    }
    return result;
}

QString ConnectionImporter::decodeSubscription(const QString& body, QString* error)
{
    const QString cleaned = stripSubscriptionNoise(body);
    if (cleaned.isEmpty()) {
        if (error)
            *error = QStringLiteral("subscription body is empty");
        return {};
    }
    if (looksLikeJsonBody(cleaned) || cleaned.contains(QStringLiteral("://")))
        return cleaned;
    QString decoded;
    if (decodeBase64Subscription(cleaned, &decoded))
        return decoded;
    if (error) {
        *error = QStringLiteral(
            "subscription body is not a URI list, base64 text, or a sing-box/Xray JSON configuration");
    }
    return {};
}

QStringList ConnectionImporter::splitUriList(const QString& text)
{
    QStringList result;
    const QStringList lines = text.split(QRegularExpression(QStringLiteral("[\\r\\n]+")),
                                         Qt::SkipEmptyParts);
    for (const QString& raw : lines) {
        const QString line = raw.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))
            || line.startsWith(QLatin1Char(';'))
            || line.startsWith(QStringLiteral("happ://"), Qt::CaseInsensitive))
            continue;
        if (line.contains(QStringLiteral("://")))
            result.append(line);
    }
    return result;
}

QByteArray ConnectionImporter::fingerprint(const Connection& connection, const QJsonObject& secrets)
{
    const QJsonObject root{{QStringLiteral("type"), connectionTypeId(connection.type)},
                           {QStringLiteral("config"), connection.config},
                           {QStringLiteral("secrets"), secrets}};
    const QByteArray canonical = QJsonDocument(root).toJson(QJsonDocument::Compact);
    return QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex();
}

} // namespace vpn
