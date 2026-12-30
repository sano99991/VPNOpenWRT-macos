#pragma once

#include <QByteArray>
#include <QString>

namespace vpn {
namespace androidbridge {

// Calls static methods of org.vpnopenwrt.qt.VpnBridge via QJniObject.
QByteArray encryptSecret(const QByteArray& plain, QString* error = nullptr);
QByteArray decryptSecret(const QByteArray& blob, QString* error = nullptr);

QString startVpn(const QString& configJson, const QString& configPath);
void stopVpn();
QString vpnStatus();

QString deviceId();
QString osVersion();
QString appFilesDir();

} // namespace androidbridge
} // namespace vpn
