#pragma once

#include "lists.h"
#include "model.h"

#include <QDialog>
#include <QJsonObject>
#include <QLabel>
#include <QSet>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QSpinBox;
class QStackedWidget;
class QWidget;

namespace vpn {

class RuleDialog : public QDialog {
    Q_OBJECT

public:
    RuleDialog(const Rule& rule, const RoutingProfile& profile, const ListCatalog& catalog,
               QWidget* parent = nullptr);
    Rule result() const { return m_result; }

    void accept() override;

private:
    void filterLists(const QString& text);

    const RoutingProfile& m_profile;
    Rule m_result;
    QLineEdit* m_nameRu = nullptr;
    QLineEdit* m_nameEn = nullptr;
    QCheckBox* m_enabled = nullptr;
    QComboBox* m_target = nullptr;
    QPlainTextEdit* m_domains = nullptr;
    QCheckBox* m_advanced = nullptr;
    QPlainTextEdit* m_ipCidrs = nullptr;
    QLineEdit* m_listFilter = nullptr;
    QListWidget* m_lists = nullptr;
};

class ConnectionDialog : public QDialog {
    Q_OBJECT

public:
    ConnectionDialog(const Connection& connection, const QJsonObject& secrets, bool isNew,
                     QWidget* parent = nullptr);

    Connection result() const { return m_connection; }
    QJsonObject resultSecrets() const { return m_secrets; }

    void accept() override;

private:
    void buildUi();
    QWidget* buildWireGuardPage();
    QWidget* buildOpenVpnPage();
    QWidget* buildProxyPage();
    void loadFromConnection();
    void updateProxyFieldVisibility();
    void updateTypeHint();
    ConnectionType selectedType() const;

    Connection m_connection;
    QJsonObject m_secrets;
    bool m_isNew = true;

    QLineEdit* m_name = nullptr;
    QCheckBox* m_enabled = nullptr;
    QComboBox* m_type = nullptr;
    QLabel* m_typeHint = nullptr;
    QStackedWidget* m_pages = nullptr;

    // WireGuard / AmneziaWG
    QLineEdit* m_wgPrivateKey = nullptr;
    QPlainTextEdit* m_wgAddresses = nullptr;
    QLineEdit* m_wgDns = nullptr;
    QSpinBox* m_wgMtu = nullptr;
    QSpinBox* m_wgListenPort = nullptr;
    QLineEdit* m_wgEndpoint = nullptr;
    QSpinBox* m_wgPort = nullptr;
    QLineEdit* m_wgPublicKey = nullptr;
    QLineEdit* m_wgPresharedKey = nullptr;
    QLineEdit* m_wgAllowedIps = nullptr;
    QSpinBox* m_wgKeepalive = nullptr;
    QLineEdit* m_awgBindInterface = nullptr;

    // OpenVPN
    QLineEdit* m_ovpnServer = nullptr;
    QSpinBox* m_ovpnPort = nullptr;
    QComboBox* m_ovpnNetwork = nullptr;
    QLineEdit* m_ovpnServerName = nullptr;
    QLineEdit* m_ovpnUsername = nullptr;
    QLineEdit* m_ovpnPassword = nullptr;
    QPlainTextEdit* m_ovpnCa = nullptr;
    QPlainTextEdit* m_ovpnCert = nullptr;
    QPlainTextEdit* m_ovpnKey = nullptr;
    QLineEdit* m_ovpnFingerprints = nullptr;
    QComboBox* m_ovpnWrapType = nullptr;
    QComboBox* m_ovpnWrapDirection = nullptr;
    QPlainTextEdit* m_ovpnWrapKey = nullptr;
    QLineEdit* m_ovpnDataCiphers = nullptr;
    QLineEdit* m_ovpnAuth = nullptr;

    // VLESS / VMess / Trojan / Shadowsocks / Hysteria2
    QLineEdit* m_proxyServer = nullptr;
    QSpinBox* m_proxyPort = nullptr;
    QLineEdit* m_proxyCredential = nullptr;
    QLineEdit* m_proxyMethod = nullptr;
    QLineEdit* m_proxyFlow = nullptr;
    QLineEdit* m_proxyCipher = nullptr;
    QSpinBox* m_proxyAlterId = nullptr;
    QLineEdit* m_proxyObfs = nullptr;
    QLineEdit* m_proxyObfsPassword = nullptr;
    QCheckBox* m_proxyTls = nullptr;
    QLineEdit* m_proxyServerName = nullptr;
    QLineEdit* m_proxyFingerprint = nullptr;
    QCheckBox* m_proxyInsecure = nullptr;
    QComboBox* m_proxyTransport = nullptr;
    QLineEdit* m_proxyPath = nullptr;
    QLineEdit* m_proxyHost = nullptr;
    QLineEdit* m_proxyServiceName = nullptr;
};

class TextImportDialog : public QDialog {
    Q_OBJECT

public:
    explicit TextImportDialog(QWidget* parent = nullptr);
    QString text() const;
    QString name() const;

private:
    QLineEdit* m_name = nullptr;
    QPlainTextEdit* m_text = nullptr;
};

} // namespace vpn
