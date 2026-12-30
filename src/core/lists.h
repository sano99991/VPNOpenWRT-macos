#pragma once

#include "model.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QStringList>

namespace vpn {

struct ListInfo {
    QString id;
    LocalizedName names;
    QString kind;
    bool defaultIncluded = false;
    QString note;
};

class ListCatalog {
public:
    static ListCatalog load(const QJsonObject& object, QString* error);
    QSet<QString> ids() const;
    const ListInfo* find(const QString& id) const;
    QList<ListInfo> sorted(const QString& language) const;

private:
    QHash<QString, ListInfo> m_lists;
};

class MaterializedLists {
public:
    static MaterializedLists load(const QJsonObject& object, QString* error);

    QHash<QString, QStringList> patterns;
    bool demo = false;
    QString generatedAt;
    QString note;
    int skipped = 0;

    bool contains(const QString& id) const { return patterns.contains(id); }
    int count(const QString& id) const { return patterns.value(id).size(); }
};

} // namespace vpn
