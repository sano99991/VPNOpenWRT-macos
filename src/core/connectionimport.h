#pragma once

#include "model.h"

#include <QByteArray>
#include <QDateTime>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace vpn {

struct ImportedConnection {
    Connection connection;
    QStringList warnings;

    bool ok() const { return !connection.id.isEmpty(); }
};

// A subscription is only a source of connection entries. The URL and the
// imported entries are stored locally; fetched content is never exported.
struct Subscription {
    QString id;
    QString name;
    QString url;
    QString format; // auto | uri-list | base64 | json
    QDateTime lastFetched;
    QString lastError;
    int importedCount = 0;

    QJsonObject toJson() const;
    static Subscription fromJson(const QJsonObject& object);
};

class ConnectionImporter {
public:
    enum class Format { Unknown, WireGuard, AmneziaWG, OpenVpn, UriList, Json };

    static Format detectFormat(const QString& text);
    static QString formatName(Format format);

    // Parses a .conf file. AmneziaWG fields are preserved but the bundled core
    // cannot execute them; see docs/KNOWN-LIMITATIONS.md.
    static ImportedConnection importWireGuard(const QString& text, const QString& name,
                                              const QString& id);
    static ImportedConnection importOpenVpn(const QString& text, const QString& name,
                                            const QString& id);
    static ImportedConnection importUri(const QString& uri, const QString& fallbackName,
                                        const QString& id);

    // Detects the format and returns one or more entries. A subscription body
    // may contain several URIs; a .conf/.ovpn body always yields one entry.
    static QList<ImportedConnection> importText(const QString& text, const QString& name,
                                                const QString& idPrefix,
                                                QStringList* globalWarnings = nullptr);

    static QString decodeSubscription(const QString& body, QString* error);
    static QStringList splitUriList(const QString& text);
    static QString makeId(const QString& typeId, const QString& name);
    static QString slugify(const QString& value, int maxLength = 32);

    // SHA-256 of the connection type, public config and secrets. Id, name and
    // UI flags are ignored so repeated subscription imports do not duplicate
    // the same server.
    static QByteArray fingerprint(const Connection& connection, const QJsonObject& secrets);
};

} // namespace vpn
