#include "lists.h"

#include "domain.h"
#include "errors.h"

#include <QJsonArray>
#include <QJsonValue>

#include <algorithm>

namespace vpn {

ListCatalog ListCatalog::load(const QJsonObject& object, QString* error)
{
    ListCatalog catalog;
    const QJsonValue listsValue = object.value(QStringLiteral("lists"));
    if (!listsValue.isArray()) {
        if (error)
            *error = QStringLiteral("lists.catalog.json: 'lists' must be an array");
        return catalog;
    }
    for (const QJsonValue& value : listsValue.toArray()) {
        if (!value.isObject()) {
            if (error)
                *error = QStringLiteral("lists.catalog.json: list entry must be an object");
            return {};
        }
        const QJsonObject item = value.toObject();
        ListInfo info;
        info.id = item.value(QStringLiteral("id")).toString();
        if (!isValidId(info.id)) {
            if (error)
                *error = QStringLiteral("lists.catalog.json: invalid list id '%1'").arg(info.id);
            return {};
        }
        try {
            info.names = LocalizedName::fromJson(item.value(QStringLiteral("names")),
                                                 QStringLiteral("list %1").arg(info.id));
        } catch (const RuleModelError& exception) {
            if (error)
                *error = exception.message();
            return {};
        }
        info.kind = item.value(QStringLiteral("kind")).toString();
        info.defaultIncluded = item.value(QStringLiteral("defaultIncluded")).toBool(false);
        info.note = item.value(QStringLiteral("note")).toString();
        catalog.m_lists.insert(info.id, info);
    }
    return catalog;
}

QSet<QString> ListCatalog::ids() const
{
    QSet<QString> result;
    for (auto it = m_lists.begin(); it != m_lists.end(); ++it)
        result.insert(it.key());
    return result;
}

const ListInfo* ListCatalog::find(const QString& id) const
{
    const auto it = m_lists.constFind(id);
    return it == m_lists.constEnd() ? nullptr : &it.value();
}

QList<ListInfo> ListCatalog::sorted(const QString& language) const
{
    QList<ListInfo> result = m_lists.values();
    std::sort(result.begin(), result.end(), [&language](const ListInfo& a, const ListInfo& b) {
        const QString left = a.names.display(language).toCaseFolded();
        const QString right = b.names.display(language).toCaseFolded();
        if (left != right)
            return left < right;
        return a.id < b.id;
    });
    return result;
}

MaterializedLists MaterializedLists::load(const QJsonObject& object, QString* error)
{
    MaterializedLists result;
    const QJsonValue listsValue = object.value(QStringLiteral("lists"));
    if (!listsValue.isObject()) {
        if (error)
            *error = QStringLiteral("lists.materialized.json: 'lists' must be an object");
        return result;
    }
    result.demo = object.value(QStringLiteral("demo")).toBool(false);
    result.generatedAt = object.value(QStringLiteral("generatedAt")).toString();
    result.note = object.value(QStringLiteral("note")).toString();

    const QJsonObject lists = listsValue.toObject();
    for (auto it = lists.begin(); it != lists.end(); ++it) {
        if (!isValidId(it.key()))
            continue;
        QJsonArray entries;
        if (it.value().isArray()) {
            entries = it.value().toArray();
        } else if (it.value().isObject()) {
            const QJsonValue patterns = it.value().toObject().value(QStringLiteral("patterns"));
            if (patterns.isArray())
                entries = patterns.toArray();
        }
        QStringList normalized;
        for (const QJsonValue& entry : entries) {
            if (!entry.isString()) {
                ++result.skipped;
                continue;
            }
            const QString raw = entry.toString().trimmed();
            if (raw.isEmpty()) {
                ++result.skipped;
                continue;
            }
            const bool exact = raw.startsWith(QLatin1Char('='));
            try {
                const QString domain = normalizeDomain(exact ? raw.mid(1) : raw);
                const QString value = (exact ? QStringLiteral("=") : QString()) + domain;
                if (!normalized.contains(value))
                    normalized.append(value);
            } catch (const RuleModelError&) {
                ++result.skipped;
            }
        }
        result.patterns.insert(it.key(), normalized);
    }
    return result;
}

} // namespace vpn
