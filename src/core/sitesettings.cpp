#include "sitesettings.h"

#include "domain.h"
#include "errors.h"

#include <QRegularExpression>
#include <QUrl>

namespace vpn {
namespace {

const QString kManagedRuleId = siteSettingsRuleId();
const QString kManagedSlotRef = siteSettingsSlotRef();

int findManagedRule(const RoutingProfile& profile)
{
    for (int i = 0; i < profile.rules.size(); ++i) {
        const Rule& rule = profile.rules.at(i);
        if (rule.id == kManagedRuleId && rule.target.kind == TargetKind::Connection
            && rule.target.connectionRef == kManagedSlotRef)
            return i;
    }
    return -1;
}

bool ruleIdTaken(const RoutingProfile& profile, const QString& id)
{
    for (const Rule& rule : profile.rules) {
        if (rule.id == id)
            return true;
    }
    return false;
}

void ensureSlot(RoutingProfile& profile, const QString& ref)
{
    if (profile.slot(ref))
        return;
    ConnectionSlot slot;
    slot.ref = ref;
    slot.label = LocalizedName{QStringLiteral("Сайты из настроек"),
                               QStringLiteral("Sites from settings")};
    profile.connectionSlots.append(slot);
}

} // namespace

SiteSelection effectiveSiteSelection(const RoutingProfile& profile)
{
    SiteSelection result;
    for (const Rule& rule : profile.rules) {
        if (!rule.enabled || rule.target.kind != TargetKind::Connection)
            continue;
        for (const QString& id : rule.addresses.readyLists) {
            if (!result.lists.contains(id))
                result.lists.append(id);
        }
        for (const QString& domain : rule.addresses.domains) {
            if (!result.domains.contains(domain))
                result.domains.append(domain);
        }
    }
    return result;
}

QStringList parseSiteDomains(const QString& text, QStringList* errors)
{
    QStringList result;
    const QStringList tokens = text.split(QRegularExpression(QStringLiteral("[\\s,;]+")),
                                          Qt::SkipEmptyParts);
    for (const QString& rawToken : tokens) {
        const QString token = rawToken.trimmed();
        if (token.isEmpty())
            continue;
        QString candidate = token;
        if (candidate.contains(QStringLiteral("://"))) {
            const QUrl url(candidate);
            if (url.isValid() && !url.host().isEmpty())
                candidate = url.host();
        } else {
            static const QRegularExpression pathPart(QStringLiteral("[/?#].*$"));
            candidate.remove(pathPart);
        }
        try {
            const QString domain = normalizeDomain(candidate);
            if (!result.contains(domain))
                result.append(domain);
        } catch (const RuleModelError&) {
            // The UI shows the offending entry verbatim, so keep it language-neutral.
            if (errors)
                errors->append(token);
        }
    }
    return result;
}

SiteSyncResult applySiteSelection(AppState& state, const QString& profileId,
                                  const QStringList& lists, const QStringList& domains,
                                  const QString& connectionId,
                                  const QSet<QString>& knownLists)
{
    SiteSyncResult result;
    RoutingProfile* profile = state.profile(profileId);
    if (!profile)
        return result;

    QStringList requestedLists;
    for (const QString& raw : lists) {
        const QString id = raw.trimmed();
        if (id.isEmpty())
            continue;
        if (!knownLists.isEmpty() && !knownLists.contains(id))
            continue;
        if (!requestedLists.contains(id))
            requestedLists.append(id);
    }
    QStringList requestedDomains;
    for (const QString& raw : domains) {
        const QString domain = raw.trimmed();
        if (domain.isEmpty() || requestedDomains.contains(domain))
            continue;
        requestedDomains.append(domain);
    }

    const SiteSelection current = effectiveSiteSelection(*profile);
    QStringList listsToAdd;
    QStringList listsToRemove;
    QStringList domainsToAdd;
    QStringList domainsToRemove;
    for (const QString& id : requestedLists) {
        if (!current.lists.contains(id))
            listsToAdd.append(id);
    }
    for (const QString& id : current.lists) {
        if (!requestedLists.contains(id))
            listsToRemove.append(id);
    }
    for (const QString& domain : requestedDomains) {
        if (!current.domains.contains(domain))
            domainsToAdd.append(domain);
    }
    for (const QString& domain : current.domains) {
        if (!requestedDomains.contains(domain))
            domainsToRemove.append(domain);
    }

    if (!listsToAdd.isEmpty() || !domainsToAdd.isEmpty()) {
        int index = findManagedRule(*profile);
        if (index < 0) {
            QString id = kManagedRuleId;
            int suffix = 2;
            while (ruleIdTaken(*profile, id)) {
                id = QStringLiteral("%1-%2").arg(kManagedRuleId).arg(suffix);
                ++suffix;
            }
            Rule managed;
            managed.id = id;
            managed.name = LocalizedName{QStringLiteral("Сайты из настроек"),
                                         QStringLiteral("Sites from settings")};
            managed.enabled = true;
            managed.target = Target::connection(kManagedSlotRef);
            // Put the managed rule first so that at equal specificity the
            // site explicitly selected here wins over older direct/block rules.
            profile->rules.prepend(managed);
            ensureSlot(*profile, kManagedSlotRef);
            index = 0;
            result.managedRuleCreated = true;
        }
        Rule& managed = profile->rules[index];
        if (!managed.enabled) {
            // A disabled managed rule still holds stale addresses that were
            // not visible in Settings. Re-enable it with only fresh additions.
            managed.addresses = {};
            managed.enabled = true;
        }
        ensureSlot(*profile, kManagedSlotRef);
        for (const QString& id : listsToAdd) {
            if (!managed.addresses.readyLists.contains(id)) {
                managed.addresses.readyLists.append(id);
                ++result.listsAdded;
            }
        }
        for (const QString& domain : domainsToAdd) {
            if (!managed.addresses.domains.contains(domain)) {
                managed.addresses.domains.append(domain);
                ++result.domainsAdded;
            }
        }
    }

    if (!listsToRemove.isEmpty() || !domainsToRemove.isEmpty()) {
        for (int i = profile->rules.size() - 1; i >= 0; --i) {
            Rule& rule = profile->rules[i];
            if (!rule.enabled || rule.target.kind != TargetKind::Connection)
                continue;
            const bool wasManaged =
                rule.id == kManagedRuleId && rule.target.connectionRef == kManagedSlotRef;
            bool modified = false;
            for (const QString& id : listsToRemove) {
                const int removed = rule.addresses.readyLists.removeAll(id);
                if (removed > 0) {
                    result.listsRemoved += removed;
                    modified = true;
                }
            }
            for (const QString& domain : domainsToRemove) {
                const int removed = rule.addresses.domains.removeAll(domain);
                if (removed > 0) {
                    result.domainsRemoved += removed;
                    modified = true;
                }
            }
            if (modified && rule.addresses.isEmpty()) {
                if (wasManaged)
                    result.managedRuleRemoved = true;
                profile->rules.removeAt(i);
                ++result.rulesRemoved;
            }
        }
    }

    if (findManagedRule(*profile) < 0) {
        bool referenced = false;
        for (const Rule& rule : profile->rules) {
            if (rule.target.kind == TargetKind::Connection
                && rule.target.connectionRef == kManagedSlotRef) {
                referenced = true;
                break;
            }
        }
        if (!referenced) {
            for (int i = profile->connectionSlots.size() - 1; i >= 0; --i) {
                if (profile->connectionSlots.at(i).ref == kManagedSlotRef)
                    profile->connectionSlots.removeAt(i);
            }
            if (state.bindings.contains(profileId))
                state.bindings[profileId].remove(kManagedSlotRef);
        }
    }

    if (!connectionId.isEmpty() && state.connection(connectionId)) {
        for (const Rule& rule : profile->rules) {
            if (!rule.enabled || rule.target.kind != TargetKind::Connection)
                continue;
            const QString ref = rule.target.connectionRef;
            ensureSlot(*profile, ref);
            if (state.boundConnectionId(profileId, ref) != connectionId) {
                state.bind(profileId, ref, connectionId);
                ++result.bindingsChanged;
            }
        }
    }

    result.changed = (result.listsAdded + result.listsRemoved + result.domainsAdded
                          + result.domainsRemoved + result.bindingsChanged + result.rulesRemoved
                      > 0)
        || result.managedRuleCreated || result.managedRuleRemoved;
    return result;
}

QString primaryConnectionId(const AppState& state, const QString& preferred)
{
    if (!preferred.isEmpty() && state.connection(preferred))
        return preferred;
    for (const Connection& connection : state.connections) {
        if (connection.enabled)
            return connection.id;
    }
    if (!state.connections.isEmpty())
        return state.connections.first().id;
    return {};
}

int bindUnboundRuleSlots(AppState& state, const QString& profileId, const QString& connectionId)
{
    RoutingProfile* profile = state.profile(profileId);
    if (!profile || !state.connection(connectionId))
        return 0;
    int bound = 0;
    for (const Rule& rule : profile->rules) {
        if (rule.target.kind != TargetKind::Connection)
            continue;
        const QString ref = rule.target.connectionRef;
        ensureSlot(*profile, ref);
        const QString current = state.boundConnectionId(profileId, ref);
        if (current.isEmpty() || !state.connection(current)) {
            state.bind(profileId, ref, connectionId);
            ++bound;
        }
    }
    return bound;
}

} // namespace vpn
