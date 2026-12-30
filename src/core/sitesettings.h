#pragma once

#include "appstate.h"
#include "model.h"

#include <QSet>
#include <QString>
#include <QStringList>

namespace vpn {

// Friendly "which sites use VPN" layer.
//
// The Settings page edits a single managed rule ("settings-sites") with a
// dedicated slot ("vpn-sites"). Selections are synchronized with all enabled
// connection-target rules: unchecking a site removes it from every rule, while
// checking adds it to the managed rule. Custom domains work the same way.

inline QString siteSettingsRuleId()
{
    return QStringLiteral("settings-sites");
}

inline QString siteSettingsSlotRef()
{
    return QStringLiteral("vpn-sites");
}

struct SiteSelection {
    QStringList lists;
    QStringList domains;

    bool isEmpty() const { return lists.isEmpty() && domains.isEmpty(); }
};

// Union of ready lists and explicit domains of enabled rules that route
// traffic through a connection slot.
SiteSelection effectiveSiteSelection(const RoutingProfile& profile);

struct SiteSyncResult {
    bool changed = false;
    int listsAdded = 0;
    int listsRemoved = 0;
    int domainsAdded = 0;
    int domainsRemoved = 0;
    int rulesRemoved = 0;
    int bindingsChanged = 0;
    bool managedRuleCreated = false;
    bool managedRuleRemoved = false;
};

// Applies the checkbox/domain selection to the profile. When connectionId is
// a valid connection, slots of all enabled connection-target rules are bound
// to it.
SiteSyncResult applySiteSelection(AppState& state, const QString& profileId,
                                  const QStringList& lists, const QStringList& domains,
                                  const QString& connectionId,
                                  const QSet<QString>& knownLists = {});

// Splits comma/semicolon/whitespace separated input, accepts URLs and
// normalizes each domain. Invalid tokens are reported via errors and skipped.
QStringList parseSiteDomains(const QString& text, QStringList* errors = nullptr);

// Preferred connection if it still exists, otherwise the first enabled
// connection, otherwise the first connection; empty when there are none.
QString primaryConnectionId(const AppState& state, const QString& preferred = {});

// Binds slots of connection-target rules that are unbound (or point to a
// missing connection) to connectionId. Existing valid bindings are kept.
// Returns the number of slots that were bound.
int bindUnboundRuleSlots(AppState& state, const QString& profileId, const QString& connectionId);

} // namespace vpn
