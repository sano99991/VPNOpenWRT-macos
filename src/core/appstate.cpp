#include "appstate.h"

#include "errors.h"
#include "logger.h"
#include "profileio.h"
#include "ruleengine.h"
#include "secretstore.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QSaveFile>
#include <QUuid>

namespace vpn {
namespace {

QJsonObject loadDefaults(const QString& path)
{
    return StateStore::loadResourceJson(path);
}

QJsonObject readJsonObject(const QString& path, QString* error)
{
    QFile file(path);
    if (!file.exists())
        return {};
    if (!file.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("cannot read %1: %2").arg(path, file.errorString());
        return {};
    }
    QJsonParseError parseError {};
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error)
            *error = QStringLiteral("invalid JSON in %1: %2").arg(path, parseError.errorString());
        return {};
    }
    return document.object();
}

bool writeJsonObject(const QString& path, const QJsonObject& object, QString* error)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error)
            *error = QStringLiteral("cannot write %1: %2").arg(path, file.errorString());
        return false;
    }
    file.write(QJsonDocument(object).toJson(QJsonDocument::Indented));
    if (!file.commit()) {
        if (error)
            *error = QStringLiteral("cannot commit %1: %2").arg(path, file.errorString());
        return false;
    }
    return true;
}

} // namespace

RoutingProfile* AppState::profile(const QString& id)
{
    for (RoutingProfile& item : profiles) {
        if (item.id == id)
            return &item;
    }
    return nullptr;
}

const RoutingProfile* AppState::profile(const QString& id) const
{
    for (const RoutingProfile& item : profiles) {
        if (item.id == id)
            return &item;
    }
    return nullptr;
}

RoutingProfile* AppState::activeProfile()
{
    RoutingProfile* current = profile(activeProfileId);
    if (!current && !profiles.isEmpty())
        current = &profiles.first();
    return current;
}

const RoutingProfile* AppState::activeProfile() const
{
    const RoutingProfile* current = profile(activeProfileId);
    if (!current && !profiles.isEmpty())
        current = &profiles.first();
    return current;
}

Connection* AppState::connection(const QString& id)
{
    for (Connection& item : connections) {
        if (item.id == id)
            return &item;
    }
    return nullptr;
}

const Connection* AppState::connection(const QString& id) const
{
    for (const Connection& item : connections) {
        if (item.id == id)
            return &item;
    }
    return nullptr;
}

QString AppState::boundConnectionId(const QString& profileId, const QString& slotRef) const
{
    const auto profileIt = bindings.constFind(profileId);
    if (profileIt == bindings.constEnd())
        return {};
    return profileIt->value(slotRef);
}

void AppState::bind(const QString& profileId, const QString& slotRef, const QString& connectionId)
{
    if (connectionId.isEmpty())
        bindings[profileId].remove(slotRef);
    else
        bindings[profileId].insert(slotRef, connectionId);
}

StateStore::StateStore(AppPaths paths)
    : m_paths(std::move(paths))
{
}

RoutingProfile StateStore::defaultProfile()
{
    RoutingProfile profile;
    profile.id = QStringLiteral("default");
    profile.name = {QStringLiteral("По умолчанию"), QStringLiteral("Default")};
    profile.description = {QStringLiteral("Пустой профиль: весь трафик напрямую. "
                                          "Добавьте правила и подключения."),
                           QStringLiteral("Empty profile: all traffic goes direct. "
                                          "Add rules and connections.")};
    profile.enabled = true;
    profile.defaultTarget = Target::direct();
    return profile;
}

QJsonObject StateStore::loadResourceJson(const QString& path)
{
    QFile file(path);
    if (!file.exists() || !file.open(QIODevice::ReadOnly))
        return {};
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll());
    return document.isObject() ? document.object() : QJsonObject();
}

bool StateStore::load(const QSet<QString>& knownLists, QString* error)
{
    m_warnings.clear();
    QString dirError;
    m_paths.ensureDirectories(&dirError);
    if (!dirError.isEmpty()) {
        if (error)
            *error = dirError;
        return false;
    }

    const QJsonObject appDefaults = loadDefaults(QStringLiteral(":/defaults/app.defaults.json"));
    const QJsonObject networkDefaults = loadDefaults(QStringLiteral(":/defaults/network.defaults.json"));

    QString readError;
    const QJsonObject stateObject = readJsonObject(m_paths.statePath(), &readError);
    if (!readError.isEmpty()) {
        m_warnings.append(readError);
        if (error)
            *error = readError;
        return false;
    }

    m_state = AppState {};
    m_state.settings.mergeDefaults(appDefaults, networkDefaults);
    if (stateObject.contains(QStringLiteral("settings")))
        m_state.settings = AppSettings::fromJson(stateObject.value(QStringLiteral("settings")).toObject());

    const QJsonValue profilesValue = stateObject.value(QStringLiteral("profiles"));
    if (profilesValue.isArray()) {
        QSet<QString> ids;
        for (const QJsonValue& value : profilesValue.toArray()) {
            try {
                RoutingProfile profile = validateProfile(value, knownLists);
                if (ids.contains(profile.id)) {
                    m_warnings.append(
                        QStringLiteral("duplicate profile id '%1' is skipped").arg(profile.id));
                    continue;
                }
                ids.insert(profile.id);
                m_state.profiles.append(profile);
            } catch (const RuleModelError& exception) {
                m_warnings.append(
                    QStringLiteral("profile is skipped: %1").arg(exception.message()));
            }
        }
    }
    if (m_state.profiles.isEmpty())
        m_state.profiles.append(defaultProfile());

    const QJsonValue connectionsValue = stateObject.value(QStringLiteral("connections"));
    if (connectionsValue.isArray()) {
        QSet<QString> ids;
        for (const QJsonValue& value : connectionsValue.toArray()) {
            try {
                Connection connection = Connection::fromJson(value.toObject());
                if (ids.contains(connection.id)) {
                    m_warnings.append(QStringLiteral("duplicate connection id '%1' is skipped")
                                          .arg(connection.id));
                    continue;
                }
                ids.insert(connection.id);
                m_state.connections.append(connection);
            } catch (const RuleModelError& exception) {
                m_warnings.append(
                    QStringLiteral("connection is skipped: %1").arg(exception.message()));
            }
        }
    }

    const QJsonValue subscriptionsValue = stateObject.value(QStringLiteral("subscriptions"));
    if (subscriptionsValue.isArray()) {
        for (const QJsonValue& value : subscriptionsValue.toArray()) {
            if (value.isObject())
                m_state.subscriptions.append(Subscription::fromJson(value.toObject()));
        }
    }

    const QJsonObject bindingsObject = stateObject.value(QStringLiteral("bindings")).toObject();
    for (auto it = bindingsObject.begin(); it != bindingsObject.end(); ++it) {
        const QJsonObject slotMap = it.value().toObject();
        for (auto slotIt = slotMap.begin(); slotIt != slotMap.end(); ++slotIt) {
            if (slotIt.value().isString() && !slotIt.value().toString().isEmpty())
                m_state.bindings[it.key()].insert(slotIt.key(), slotIt.value().toString());
        }
    }

    const QString active = stateObject.value(QStringLiteral("activeProfile")).toString();
    if (!active.isEmpty() && m_state.profile(active))
        m_state.activeProfileId = active;
    else
        m_state.activeProfileId = m_state.profiles.first().id;
    m_state.settings.activeProfileId = m_state.activeProfileId;

    QString secretsError;
    if (!loadSecrets(&secretsError)) {
        m_warnings.append(secretsError);
        m_connectionSecrets = {};
        m_secretsLoaded = false;
    } else {
        m_secretsLoaded = true;
    }

    if (m_state.settings.logLevel.isEmpty())
        m_state.settings.logLevel = QStringLiteral("info");
    ensureClashSecret();
    Logger::instance().setLevel(logLevelFromId(m_state.settings.logLevel));
    return true;
}

bool StateStore::loadSecrets(QString* error)
{
    m_clashSecret.clear();
    QFile file(m_paths.secretsPath());
    if (!file.exists())
        return true;
    if (!file.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("cannot read secrets: %1").arg(file.errorString());
        return false;
    }
    const QByteArray blob = file.readAll();
    QString dpapiError;
    const QJsonObject root = SecretStore::unprotectJson(blob, &dpapiError);
    if (root.isEmpty()) {
        if (error)
            *error = QStringLiteral("cannot decrypt secrets: %1").arg(dpapiError);
        return false;
    }
    m_connectionSecrets = root.value(QStringLiteral("connections")).toObject();
    m_clashSecret = root.value(QStringLiteral("clashSecret")).toString();
    return true;
}

bool StateStore::saveSecrets(QString* error)
{
    QJsonObject root{{QStringLiteral("connections"), m_connectionSecrets}};
    if (!m_clashSecret.isEmpty())
        root.insert(QStringLiteral("clashSecret"), m_clashSecret);
    QString dpapiError;
    const QByteArray blob = SecretStore::protectJson(root, &dpapiError);
    if (blob.isEmpty()) {
        if (error)
            *error = QStringLiteral("cannot protect secrets: %1").arg(dpapiError);
        return false;
    }
    QSaveFile file(m_paths.secretsPath());
    if (!file.open(QIODevice::WriteOnly)) {
        if (error)
            *error = QStringLiteral("cannot write secrets: %1").arg(file.errorString());
        return false;
    }
    file.write(blob);
    if (!file.commit()) {
        if (error)
            *error = QStringLiteral("cannot commit secrets: %1").arg(file.errorString());
        return false;
    }
    m_secretsLoaded = true;
    return true;
}

bool StateStore::clearSecrets(QString* error)
{
    QString clearError;
    if (!SecretStore::clear(&clearError)) {
        if (error)
            *error = clearError;
        return false;
    }
    m_connectionSecrets = {};
    m_clashSecret.clear();
    m_secretsLoaded = false;
    if (QFile::exists(m_paths.secretsPath()) && !QFile::remove(m_paths.secretsPath())) {
        if (error)
            *error = QStringLiteral("cannot remove secrets.bin");
        return false;
    }
    return true;
}

bool StateStore::saveState(QString* error)
{
    QJsonArray profiles;
    for (const RoutingProfile& profile : m_state.profiles)
        profiles.append(profile.toJson());

    QJsonArray connections;
    for (const Connection& connection : m_state.connections)
        connections.append(connection.toJson());

    QJsonArray subscriptions;
    for (const Subscription& subscription : m_state.subscriptions)
        subscriptions.append(subscription.toJson());

    QJsonObject bindings;
    for (auto it = m_state.bindings.begin(); it != m_state.bindings.end(); ++it) {
        QJsonObject slotMap;
        for (auto slotIt = it.value().begin(); slotIt != it.value().end(); ++slotIt)
            slotMap.insert(slotIt.key(), slotIt.value());
        if (!slotMap.isEmpty())
            bindings.insert(it.key(), slotMap);
    }

    QJsonObject root{{QStringLiteral("schema"), QStringLiteral("vpnopenwrt/state@1")},
                     {QStringLiteral("settings"), m_state.settings.toJson()},
                     {QStringLiteral("profiles"), profiles},
                     {QStringLiteral("connections"), connections},
                     {QStringLiteral("subscriptions"), subscriptions},
                     {QStringLiteral("bindings"), bindings},
                     {QStringLiteral("activeProfile"), m_state.activeProfileId}};
    return writeJsonObject(m_paths.statePath(), root, error);
}

bool StateStore::save(QString* error)
{
    if (m_state.activeProfileId.isEmpty() && !m_state.profiles.isEmpty())
        m_state.activeProfileId = m_state.profiles.first().id;
    m_state.settings.activeProfileId = m_state.activeProfileId;
    ensureClashSecret();
    if (!saveState(error))
        return false;
    return saveSecrets(error);
}

QJsonObject StateStore::secretsFor(const QString& connectionId) const
{
    return m_connectionSecrets.value(connectionId).toObject();
}

void StateStore::setSecretsFor(const QString& connectionId, const QJsonObject& secrets)
{
    if (secrets.isEmpty())
        m_connectionSecrets.remove(connectionId);
    else
        m_connectionSecrets.insert(connectionId, secrets);
}

void StateStore::removeSecretsFor(const QString& connectionId)
{
    m_connectionSecrets.remove(connectionId);
}

QString StateStore::clashSecret() const
{
    return m_clashSecret;
}

QString StateStore::ensureClashSecret()
{
    if (m_clashSecret.isEmpty()) {
        m_clashSecret = QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-'));
        m_clashSecret += QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-'));
    }
    return m_clashSecret;
}

} // namespace vpn
