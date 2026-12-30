#pragma once

#include "connectionimport.h"
#include "model.h"
#include "paths.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

namespace vpn {

struct AppState {
    AppSettings settings;
    QList<RoutingProfile> profiles;
    QList<Connection> connections;
    QList<Subscription> subscriptions;
    // profileId -> slot ref -> connection id
    QHash<QString, QHash<QString, QString>> bindings;
    QString activeProfileId = QStringLiteral("default");

    RoutingProfile* profile(const QString& id);
    const RoutingProfile* profile(const QString& id) const;
    RoutingProfile* activeProfile();
    const RoutingProfile* activeProfile() const;
    Connection* connection(const QString& id);
    const Connection* connection(const QString& id) const;
    QString boundConnectionId(const QString& profileId, const QString& slotRef) const;
    void bind(const QString& profileId, const QString& slotRef, const QString& connectionId);
};

// Owns state.json and secrets.bin. Both are written atomically. Secrets are
// protected with DPAPI and never leave the machine.
class StateStore {
public:
    explicit StateStore(AppPaths paths);

    bool load(const QSet<QString>& knownLists, QString* error = nullptr);
    bool save(QString* error = nullptr);

    AppState& state() { return m_state; }
    const AppState& state() const { return m_state; }

    QJsonObject secretsFor(const QString& connectionId) const;
    void setSecretsFor(const QString& connectionId, const QJsonObject& secrets);
    void removeSecretsFor(const QString& connectionId);
    bool clearSecrets(QString* error = nullptr);

    QString clashSecret() const;
    QString ensureClashSecret();

    QStringList warnings() const { return m_warnings; }
    bool secretsAvailable() const { return m_secretsLoaded; }

    static RoutingProfile defaultProfile();
    static QJsonObject loadResourceJson(const QString& path);

private:
    bool loadSecrets(QString* error);
    bool saveSecrets(QString* error);
    bool saveState(QString* error);

    AppPaths m_paths;
    AppState m_state;
    QJsonObject m_connectionSecrets;
    QString m_clashSecret;
    QStringList m_warnings;
    bool m_secretsLoaded = false;
};

} // namespace vpn
