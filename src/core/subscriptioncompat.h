#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>

namespace vpn {

// Subscription download compatibility with Happ 4.5.3 providers.
// Sends the headers required by subscription servers that identify the client
// by User-Agent + X-Hwid, and detects provider "message" subscriptions that
// contain limit/expiry notices disguised as proxy URIs.
namespace SubscriptionCompat {

QString userAgent();
QString deviceHwid();
QHash<QByteArray, QByteArray> headers(const QString& language);

bool isPlaceholderUri(const QString& uri);
bool isProviderMessage(const QString& body);

} // namespace SubscriptionCompat
} // namespace vpn
