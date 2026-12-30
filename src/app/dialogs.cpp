#include "dialogs.h"

#include "domain.h"
#include "errors.h"
#include "i18n.h"
#include "ipaddress.h"
#include "ruleengine.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSpinBox>
#include <QStackedWidget>
#include <QVBoxLayout>

namespace vpn {
namespace {

QStringList splitTokens(const QString& text)
{
    return text.split(QRegularExpression(QStringLiteral("[\\s,;]+")), Qt::SkipEmptyParts);
}

QStringList linesOf(const QPlainTextEdit* edit)
{
    QStringList result;
    for (const QString& line : edit->toPlainText().split(QLatin1Char('\n'))) {
        const QString trimmed = line.trimmed();
        if (!trimmed.isEmpty())
            result.append(trimmed);
    }
    return result;
}

QString jsonString(const QJsonObject& object, const QString& key, const QString& fallback = {})
{
    const QJsonValue value = object.value(key);
    return value.isString() ? value.toString() : fallback;
}

int jsonInt(const QJsonValue& value, int fallback = 0)
{
    if (value.isDouble())
        return value.toInt(fallback);
    if (value.isString()) {
        bool ok = false;
        const int parsed = value.toString().trimmed().toInt(&ok);
        return ok ? parsed : fallback;
    }
    return fallback;
}

QStringList jsonStringList(const QJsonValue& value)
{
    QStringList result;
    for (const QJsonValue& item : value.toArray()) {
        if (item.isString())
            result.append(item.toString());
    }
    return result;
}

} // namespace

// ---------------------------------------------------------------------------
// RuleDialog
// ---------------------------------------------------------------------------

RuleDialog::RuleDialog(const Rule& rule, const RoutingProfile& profile, const ListCatalog& catalog,
                       QWidget* parent)
    : QDialog(parent)
    , m_profile(profile)
    , m_result(rule)
{
    setWindowTitle(rule.name.isEmpty() ? I18n::t("New rule", "Новое правило")
                                       : I18n::t("Edit rule", "Изменение правила"));
    setMinimumWidth(620);
    auto* root = new QVBoxLayout(this);

    auto* form = new QFormLayout;
    m_nameRu = new QLineEdit(rule.name.ru, this);
    m_nameEn = new QLineEdit(rule.name.en, this);
    form->addRow(I18n::t("Name (RU)", "Название (RU)"), m_nameRu);
    form->addRow(I18n::t("Name (EN)", "Название (EN)"), m_nameEn);

    m_enabled = new QCheckBox(I18n::t("Rule is enabled", "Правило включено"), this);
    m_enabled->setChecked(rule.enabled);
    form->addRow(QString(), m_enabled);

    m_target = new QComboBox(this);
    m_target->addItem(I18n::t("Direct (without VPN)", "Напрямую (без VPN)"), QStringLiteral("direct"));
    m_target->addItem(I18n::t("Block", "Блокировать"), QStringLiteral("block"));
    for (const ConnectionSlot& slot : profile.connectionSlots) {
        const QString label = slot.label.has_value()
            ? slot.label->display(I18n::language())
            : slot.ref;
        m_target->addItem(I18n::t("Via %1", "Через %1").arg(label),
                          QStringLiteral("slot:") + slot.ref);
    }
    const QString wanted = rule.target.kind == TargetKind::Connection
        ? QStringLiteral("slot:") + rule.target.connectionRef
        : rule.target.kind == TargetKind::Block ? QStringLiteral("block") : QStringLiteral("direct");
    const int targetIndex = m_target->findData(wanted);
    m_target->setCurrentIndex(targetIndex >= 0 ? targetIndex : 0);
    form->addRow(I18n::t("Action", "Действие"), m_target);
    root->addLayout(form);

    auto* domainGroup = new QGroupBox(
        I18n::t("Domains (suffix match, one per line)", "Домены (по суффиксу, по одному в строке)"),
        this);
    auto* domainLayout = new QVBoxLayout(domainGroup);
    m_domains = new QPlainTextEdit(domainGroup);
    m_domains->setPlaceholderText(QStringLiteral("example.com\nyoutube.com"));
    m_domains->setPlainText(rule.addresses.domains.join(QLatin1Char('\n')));
    m_domains->setMaximumHeight(110);
    domainLayout->addWidget(m_domains);
    root->addWidget(domainGroup);

    auto* listsGroup = new QGroupBox(
        I18n::t("Ready-made service lists", "Готовые списки сервисов"), this);
    auto* listsLayout = new QVBoxLayout(listsGroup);
    m_listFilter = new QLineEdit(listsGroup);
    m_listFilter->setPlaceholderText(I18n::t("Filter lists...", "Фильтр списков..."));
    listsLayout->addWidget(m_listFilter);
    m_lists = new QListWidget(listsGroup);
    m_lists->setMaximumHeight(170);
    for (const ListInfo& info : catalog.sorted(I18n::language())) {
        auto* item = new QListWidgetItem(info.names.display(I18n::language()), m_lists);
        item->setData(Qt::UserRole, info.id);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(rule.addresses.readyLists.contains(info.id) ? Qt::Checked
                                                                         : Qt::Unchecked);
        item->setToolTip(info.note);
    }
    listsLayout->addWidget(m_lists);
    connect(m_listFilter, &QLineEdit::textChanged, this, &RuleDialog::filterLists);
    root->addWidget(listsGroup);

    m_advanced = new QCheckBox(
        I18n::t("Advanced mode: IP addresses / CIDR", "Расширенный режим: IP-адреса / CIDR"),
        this);
    m_advanced->setChecked(!rule.addresses.ipCidrs.isEmpty());
    root->addWidget(m_advanced);
    m_ipCidrs = new QPlainTextEdit(this);
    m_ipCidrs->setPlaceholderText(QStringLiteral("203.0.113.0/24\n2001:db8::/32"));
    m_ipCidrs->setPlainText(rule.addresses.ipCidrs.join(QLatin1Char('\n')));
    m_ipCidrs->setMaximumHeight(80);
    m_ipCidrs->setVisible(m_advanced->isChecked());
    connect(m_advanced, &QCheckBox::toggled, m_ipCidrs, &QWidget::setVisible);
    root->addWidget(m_ipCidrs);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    translateDialogButtons(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &RuleDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    root->addWidget(buttons);
}

void RuleDialog::filterLists(const QString& text)
{
    const QString needle = text.trimmed();
    for (int i = 0; i < m_lists->count(); ++i) {
        QListWidgetItem* item = m_lists->item(i);
        const bool matches = needle.isEmpty()
            || item->text().contains(needle, Qt::CaseInsensitive)
            || item->data(Qt::UserRole).toString().contains(needle, Qt::CaseInsensitive);
        item->setHidden(!matches);
    }
}

void RuleDialog::accept()
{
    const QString ru = m_nameRu->text().trimmed();
    const QString en = m_nameEn->text().trimmed();
    if (ru.isEmpty() && en.isEmpty()) {
        QMessageBox::warning(this, windowTitle(),
                             I18n::t("Enter a rule name.", "Введите название правила."));
        return;
    }

    Addresses addresses;
    for (const QString& token : splitTokens(m_domains->toPlainText())) {
        try {
            const QString normalized = normalizeDomain(token);
            if (!addresses.domains.contains(normalized))
                addresses.domains.append(normalized);
        } catch (const RuleModelError& error) {
            QMessageBox::warning(this, windowTitle(), error.message());
            return;
        }
    }

    const QList<QListWidgetItem*> checked = m_lists->findItems(QString(), Qt::MatchContains);
    Q_UNUSED(checked);
    for (int i = 0; i < m_lists->count(); ++i) {
        QListWidgetItem* item = m_lists->item(i);
        if (item->checkState() == Qt::Checked)
            addresses.readyLists.append(item->data(Qt::UserRole).toString());
    }

    if (m_advanced->isChecked()) {
        for (const QString& token : splitTokens(m_ipCidrs->toPlainText())) {
            const auto network = IpAddress::parseCidr(token);
            if (!network.has_value()) {
                QMessageBox::warning(
                    this, windowTitle(),
                    I18n::t("Invalid IP address or CIDR: %1", "Неверный IP-адрес или CIDR: %1")
                        .arg(token));
                return;
            }
            const QString canonical = network->toCidr();
            if (!addresses.ipCidrs.contains(canonical))
                addresses.ipCidrs.append(canonical);
        }
    }

    const QString data = m_target->currentData().toString();
    Target target = Target::direct();
    if (data == QStringLiteral("block")) {
        target = Target::block();
    } else if (data.startsWith(QStringLiteral("slot:"))) {
        target = Target::connection(data.mid(5));
    }

    const bool enabled = m_enabled->isChecked();
    if (enabled && addresses.isEmpty()) {
        QMessageBox::warning(
            this, windowTitle(),
            I18n::t("An enabled rule needs at least one domain, list or IP/CIDR.",
                    "Включённому правилу нужен хотя бы один домен, список или IP/CIDR."));
        return;
    }

    m_result.name.ru = ru.isEmpty() ? en : ru;
    m_result.name.en = en.isEmpty() ? ru : en;
    m_result.enabled = enabled;
    m_result.target = target;
    m_result.addresses = addresses;
    QDialog::accept();
}

// ---------------------------------------------------------------------------
// ConnectionDialog
// ---------------------------------------------------------------------------

ConnectionDialog::ConnectionDialog(const Connection& connection, const QJsonObject& secrets,
                                   bool isNew, QWidget* parent)
    : QDialog(parent)
    , m_connection(connection)
    , m_secrets(secrets)
    , m_isNew(isNew)
{
    setWindowTitle(isNew ? I18n::t("New connection", "Новое подключение")
                         : I18n::t("Edit connection", "Изменение подключения"));
    setMinimumWidth(640);
    buildUi();
    loadFromConnection();
    updateProxyFieldVisibility();
    updateTypeHint();
}

ConnectionType ConnectionDialog::selectedType() const
{
    const auto type = connectionTypeFromId(m_type->currentData().toString());
    return type.value_or(ConnectionType::WireGuard);
}

void ConnectionDialog::buildUi()
{
    auto* root = new QVBoxLayout(this);

    auto* top = new QFormLayout;
    m_name = new QLineEdit(this);
    top->addRow(I18n::t("Name", "Название"), m_name);
    m_type = new QComboBox(this);
    for (ConnectionType type :
         {ConnectionType::WireGuard, ConnectionType::AmneziaWG, ConnectionType::OpenVPN,
          ConnectionType::Vless, ConnectionType::Vmess, ConnectionType::Trojan,
          ConnectionType::Shadowsocks, ConnectionType::Hysteria2}) {
        m_type->addItem(connectionTypeDisplay(type), connectionTypeId(type));
    }
    m_type->setEnabled(m_isNew);
    top->addRow(I18n::t("Type", "Тип"), m_type);
    m_enabled = new QCheckBox(I18n::t("Connection is enabled", "Подключение включено"), this);
    top->addRow(QString(), m_enabled);
    root->addLayout(top);

    m_typeHint = new QLabel(this);
    m_typeHint->setWordWrap(true);
    m_typeHint->setStyleSheet(QStringLiteral("color: #8a6d3b;"));
    root->addWidget(m_typeHint);

    m_pages = new QStackedWidget(this);
    m_pages->addWidget(buildWireGuardPage());
    m_pages->addWidget(buildOpenVpnPage());
    m_pages->addWidget(buildProxyPage());
    root->addWidget(m_pages, 1);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    translateDialogButtons(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &ConnectionDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    root->addWidget(buttons);

    connect(m_type, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int) {
        const ConnectionType type = selectedType();
        if (type == ConnectionType::OpenVPN)
            m_pages->setCurrentIndex(1);
        else if (type == ConnectionType::WireGuard || type == ConnectionType::AmneziaWG)
            m_pages->setCurrentIndex(0);
        else
            m_pages->setCurrentIndex(2);
        updateProxyFieldVisibility();
        updateTypeHint();
    });
}

QWidget* ConnectionDialog::buildWireGuardPage()
{
    auto* page = new QWidget(this);
    auto* form = new QFormLayout(page);
    m_wgPrivateKey = new QLineEdit(page);
    m_wgPrivateKey->setEchoMode(QLineEdit::Password);
    form->addRow(I18n::t("Private key", "Приватный ключ"), m_wgPrivateKey);
    m_wgAddresses = new QPlainTextEdit(page);
    m_wgAddresses->setPlaceholderText(QStringLiteral("10.7.0.2/32"));
    m_wgAddresses->setMaximumHeight(60);
    form->addRow(I18n::t("Interface addresses", "Адреса интерфейса"), m_wgAddresses);
    m_wgDns = new QLineEdit(page);
    m_wgDns->setPlaceholderText(QStringLiteral("10.7.0.1"));
    form->addRow(I18n::t("DNS servers", "DNS-серверы"), m_wgDns);
    m_wgMtu = new QSpinBox(page);
    m_wgMtu->setRange(0, 65535);
    form->addRow(I18n::t("MTU (0 = default)", "MTU (0 = по умолчанию)"), m_wgMtu);
    m_wgListenPort = new QSpinBox(page);
    m_wgListenPort->setRange(0, 65535);
    form->addRow(I18n::t("Listen port (0 = random)", "Порт прослушивания (0 = случайный)"),
                 m_wgListenPort);

    m_wgEndpoint = new QLineEdit(page);
    form->addRow(I18n::t("Peer endpoint", "Адрес пира"), m_wgEndpoint);
    m_wgPort = new QSpinBox(page);
    m_wgPort->setRange(0, 65535);
    m_wgPort->setValue(51820);
    form->addRow(I18n::t("Peer port", "Порт пира"), m_wgPort);
    m_wgPublicKey = new QLineEdit(page);
    form->addRow(I18n::t("Peer public key", "Публичный ключ пира"), m_wgPublicKey);
    m_wgPresharedKey = new QLineEdit(page);
    m_wgPresharedKey->setEchoMode(QLineEdit::Password);
    form->addRow(I18n::t("Preshared key", "Общий ключ (PSK)"), m_wgPresharedKey);
    m_wgAllowedIps = new QLineEdit(page);
    m_wgAllowedIps->setPlaceholderText(QStringLiteral("0.0.0.0/0, ::/0"));
    form->addRow(I18n::t("Allowed IPs", "Разрешённые IP"), m_wgAllowedIps);
    m_wgKeepalive = new QSpinBox(page);
    m_wgKeepalive->setRange(0, 65535);
    form->addRow(I18n::t("Persistent keepalive, s", "Keepalive, с"), m_wgKeepalive);
    m_awgBindInterface = new QLineEdit(page);
    m_awgBindInterface->setPlaceholderText(QStringLiteral("AmneziaWG"));
    form->addRow(I18n::t("AmneziaWG adapter (bind interface)", "Адаптер AmneziaWG (bind interface)"),
                 m_awgBindInterface);
    return page;
}

QWidget* ConnectionDialog::buildOpenVpnPage()
{
    auto* page = new QWidget(this);
    auto* form = new QFormLayout(page);
    m_ovpnServer = new QLineEdit(page);
    form->addRow(I18n::t("Server", "Сервер"), m_ovpnServer);
    m_ovpnPort = new QSpinBox(page);
    m_ovpnPort->setRange(0, 65535);
    m_ovpnPort->setValue(1194);
    form->addRow(I18n::t("Port", "Порт"), m_ovpnPort);
    m_ovpnNetwork = new QComboBox(page);
    m_ovpnNetwork->addItem(QStringLiteral("udp"), QStringLiteral("udp"));
    m_ovpnNetwork->addItem(QStringLiteral("tcp"), QStringLiteral("tcp"));
    form->addRow(I18n::t("Protocol", "Протокол"), m_ovpnNetwork);
    m_ovpnServerName = new QLineEdit(page);
    form->addRow(I18n::t("TLS server name (verify-x509-name)", "TLS-имя сервера (verify-x509-name)"),
                 m_ovpnServerName);
    m_ovpnUsername = new QLineEdit(page);
    form->addRow(I18n::t("Username", "Логин"), m_ovpnUsername);
    m_ovpnPassword = new QLineEdit(page);
    m_ovpnPassword->setEchoMode(QLineEdit::Password);
    form->addRow(I18n::t("Password", "Пароль"), m_ovpnPassword);
    m_ovpnCa = new QPlainTextEdit(page);
    m_ovpnCa->setMaximumHeight(70);
    form->addRow(I18n::t("CA certificate", "Сертификат CA"), m_ovpnCa);
    m_ovpnCert = new QPlainTextEdit(page);
    m_ovpnCert->setMaximumHeight(60);
    form->addRow(I18n::t("Client certificate", "Клиентский сертификат"), m_ovpnCert);
    m_ovpnKey = new QPlainTextEdit(page);
    m_ovpnKey->setMaximumHeight(60);
    form->addRow(I18n::t("Client key", "Ключ клиента"), m_ovpnKey);
    m_ovpnFingerprints = new QLineEdit(page);
    form->addRow(I18n::t("Peer fingerprints (SHA-256, comma-separated)",
                         "Отпечатки пира (SHA-256, через запятую)"),
                 m_ovpnFingerprints);
    m_ovpnWrapType = new QComboBox(page);
    m_ovpnWrapType->addItem(I18n::t("None", "Нет"), QString());
    m_ovpnWrapType->addItem(QStringLiteral("tls-crypt"), QStringLiteral("tls_crypt"));
    m_ovpnWrapType->addItem(QStringLiteral("tls-crypt-v2"), QStringLiteral("tls_crypt_v2"));
    m_ovpnWrapType->addItem(QStringLiteral("tls-auth"), QStringLiteral("tls_auth"));
    form->addRow(I18n::t("Control channel wrapping", "Защита управляющего канала"), m_ovpnWrapType);
    m_ovpnWrapDirection = new QComboBox(page);
    m_ovpnWrapDirection->addItem(I18n::t("Auto", "Авто"), QString());
    m_ovpnWrapDirection->addItem(QStringLiteral("client"), QStringLiteral("client"));
    m_ovpnWrapDirection->addItem(QStringLiteral("server"), QStringLiteral("server"));
    form->addRow(I18n::t("Key direction", "Направление ключа"), m_ovpnWrapDirection);
    m_ovpnWrapKey = new QPlainTextEdit(page);
    m_ovpnWrapKey->setMaximumHeight(50);
    form->addRow(I18n::t("Wrapping key", "Ключ защиты"), m_ovpnWrapKey);
    m_ovpnDataCiphers = new QLineEdit(page);
    m_ovpnDataCiphers->setPlaceholderText(QStringLiteral("AES-256-GCM:AES-128-GCM"));
    form->addRow(I18n::t("Data ciphers (: separated)", "Шифры данных (через :)"),
                 m_ovpnDataCiphers);
    m_ovpnAuth = new QLineEdit(page);
    m_ovpnAuth->setPlaceholderText(QStringLiteral("SHA256"));
    form->addRow(I18n::t("Auth digest", "Дайджест auth"), m_ovpnAuth);

    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setWidget(page);
    return scroll;
}

QWidget* ConnectionDialog::buildProxyPage()
{
    auto* page = new QWidget(this);
    auto* form = new QFormLayout(page);
    m_proxyServer = new QLineEdit(page);
    form->addRow(I18n::t("Server", "Сервер"), m_proxyServer);
    m_proxyPort = new QSpinBox(page);
    m_proxyPort->setRange(0, 65535);
    m_proxyPort->setValue(443);
    form->addRow(I18n::t("Port", "Порт"), m_proxyPort);
    m_proxyCredential = new QLineEdit(page);
    form->addRow(I18n::t("UUID / password", "UUID / пароль"), m_proxyCredential);
    m_proxyMethod = new QLineEdit(page);
    m_proxyMethod->setPlaceholderText(QStringLiteral("aes-256-gcm"));
    form->addRow(I18n::t("Method (Shadowsocks)", "Метод (Shadowsocks)"), m_proxyMethod);
    m_proxyFlow = new QLineEdit(page);
    m_proxyFlow->setPlaceholderText(QStringLiteral("xtls-rprx-vision"));
    form->addRow(I18n::t("Flow (VLESS)", "Flow (VLESS)"), m_proxyFlow);
    m_proxyCipher = new QLineEdit(page);
    m_proxyCipher->setPlaceholderText(QStringLiteral("auto"));
    form->addRow(I18n::t("Cipher (VMess)", "Шифр (VMess)"), m_proxyCipher);
    m_proxyAlterId = new QSpinBox(page);
    m_proxyAlterId->setRange(0, 65535);
    form->addRow(I18n::t("Alter ID (VMess)", "Alter ID (VMess)"), m_proxyAlterId);
    m_proxyObfs = new QLineEdit(page);
    m_proxyObfs->setPlaceholderText(QStringLiteral("salamander"));
    form->addRow(I18n::t("Obfuscation (Hysteria2)", "Обфускация (Hysteria2)"), m_proxyObfs);
    m_proxyObfsPassword = new QLineEdit(page);
    m_proxyObfsPassword->setEchoMode(QLineEdit::Password);
    form->addRow(I18n::t("Obfuscation password", "Пароль обфускации"), m_proxyObfsPassword);

    auto* tlsGroup = new QGroupBox(I18n::t("TLS", "TLS"), page);
    auto* tlsForm = new QFormLayout(tlsGroup);
    m_proxyTls = new QCheckBox(I18n::t("Enable TLS", "Включить TLS"), tlsGroup);
    tlsForm->addRow(QString(), m_proxyTls);
    m_proxyServerName = new QLineEdit(tlsGroup);
    tlsForm->addRow(I18n::t("Server name (SNI)", "Имя сервера (SNI)"), m_proxyServerName);
    m_proxyFingerprint = new QLineEdit(tlsGroup);
    m_proxyFingerprint->setPlaceholderText(QStringLiteral("chrome"));
    tlsForm->addRow(I18n::t("uTLS fingerprint", "Отпечаток uTLS"), m_proxyFingerprint);
    m_proxyInsecure = new QCheckBox(I18n::t("Allow insecure TLS", "Разрешить небезопасный TLS"),
                                    tlsGroup);
    tlsForm->addRow(QString(), m_proxyInsecure);
    form->addRow(tlsGroup);

    auto* transportGroup = new QGroupBox(I18n::t("Transport", "Транспорт"), page);
    auto* transportForm = new QFormLayout(transportGroup);
    m_proxyTransport = new QComboBox(transportGroup);
    for (const QString& type : {QStringLiteral("tcp"), QStringLiteral("ws"), QStringLiteral("grpc"),
                                QStringLiteral("http"), QStringLiteral("httpupgrade"),
                                QStringLiteral("quic")}) {
        m_proxyTransport->addItem(type, type);
    }
    transportForm->addRow(I18n::t("Type", "Тип"), m_proxyTransport);
    m_proxyPath = new QLineEdit(transportGroup);
    transportForm->addRow(I18n::t("Path", "Путь"), m_proxyPath);
    m_proxyHost = new QLineEdit(transportGroup);
    transportForm->addRow(I18n::t("Host header", "Заголовок Host"), m_proxyHost);
    m_proxyServiceName = new QLineEdit(transportGroup);
    transportForm->addRow(I18n::t("gRPC service name", "Имя сервиса gRPC"), m_proxyServiceName);
    form->addRow(transportGroup);

    connect(m_proxyTransport, &QComboBox::currentTextChanged, this,
            [this](const QString&) { updateProxyFieldVisibility(); });

    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setWidget(page);
    return scroll;
}

void ConnectionDialog::updateProxyFieldVisibility()
{
    if (!m_proxyMethod || !m_type)
        return;
    const ConnectionType type = selectedType();
    auto setRow = [this](QWidget* widget, bool visible) {
        if (auto* form = qobject_cast<QFormLayout*>(widget->parentWidget()->layout()))
            form->setRowVisible(widget, visible);
        widget->setVisible(visible);
    };
    setRow(m_proxyMethod, type == ConnectionType::Shadowsocks);
    setRow(m_proxyFlow, type == ConnectionType::Vless);
    setRow(m_proxyCipher, type == ConnectionType::Vmess);
    setRow(m_proxyAlterId, type == ConnectionType::Vmess);
    setRow(m_proxyObfs, type == ConnectionType::Hysteria2);
    setRow(m_proxyObfsPassword, type == ConnectionType::Hysteria2);
    if (m_proxyTls) {
        if (type == ConnectionType::Hysteria2) {
            m_proxyTls->setChecked(true);
            m_proxyTls->setEnabled(false);
        } else {
            m_proxyTls->setEnabled(true);
        }
    }
    if (m_proxyTransport) {
        if (QWidget* transportGroup = m_proxyTransport->parentWidget())
            transportGroup->setVisible(type != ConnectionType::Hysteria2);
        const QString transport = m_proxyTransport->currentData().toString();
        const bool pathVisible = transport == QStringLiteral("ws") || transport == QStringLiteral("http")
            || transport == QStringLiteral("httpupgrade");
        const bool hostVisible = pathVisible;
        setRow(m_proxyPath, pathVisible);
        setRow(m_proxyHost, hostVisible);
        setRow(m_proxyServiceName, transport == QStringLiteral("grpc"));
    }
}

void ConnectionDialog::updateTypeHint()
{
    if (!m_typeHint)
        return;
    const ConnectionType type = selectedType();
    if (type == ConnectionType::AmneziaWG) {
        m_typeHint->setText(I18n::t(
            "AmneziaWG obfuscation is saved, but the bundled sing-box core cannot execute it. "
            "Set 'bind interface' to an existing AmneziaWG adapter, otherwise the connection is unusable.",
            "Обфускация AmneziaWG сохраняется, но встроенное ядро sing-box её не исполняет. "
            "Укажите адаптер AmneziaWG в поле bind interface, иначе подключение непригодно."));
        m_typeHint->setVisible(true);
    } else if (type == ConnectionType::OpenVPN) {
        m_typeHint->setText(I18n::t(
            "OpenVPN requires an inline CA certificate or peer fingerprint. Username and password are optional.",
            "Для OpenVPN нужен встроенный сертификат CA или отпечаток пира. Логин и пароль необязательны."));
        m_typeHint->setVisible(true);
    } else {
        m_typeHint->clear();
        m_typeHint->setVisible(false);
    }
}

void ConnectionDialog::loadFromConnection()
{
    const Connection& c = m_connection;
    const QJsonObject& config = c.config;

    m_name->setText(c.name);
    m_enabled->setChecked(c.enabled);
    const int typeIndex = m_type->findData(connectionTypeId(c.type));
    if (typeIndex >= 0)
        m_type->setCurrentIndex(typeIndex);

    // WireGuard / AmneziaWG
    m_wgPrivateKey->setText(jsonString(m_secrets, QStringLiteral("privateKey")));
    m_wgAddresses->setPlainText(jsonStringList(config.value(QStringLiteral("addresses")))
                                    .join(QLatin1Char('\n')));
    m_wgDns->setText(jsonStringList(config.value(QStringLiteral("dns"))).join(QStringLiteral(", ")));
    m_wgMtu->setValue(jsonInt(config.value(QStringLiteral("mtu"))));
    m_wgListenPort->setValue(jsonInt(config.value(QStringLiteral("listenPort"))));
    const QJsonArray peers = config.value(QStringLiteral("peers")).toArray();
    if (!peers.isEmpty()) {
        const QJsonObject peer = peers.first().toObject();
        m_wgEndpoint->setText(jsonString(peer, QStringLiteral("endpoint")));
        m_wgPort->setValue(jsonInt(peer.value(QStringLiteral("port")), 51820));
        const QString publicKey = jsonString(peer, QStringLiteral("publicKey"));
        m_wgPublicKey->setText(publicKey);
        m_wgPresharedKey->setText(jsonString(
            m_secrets.value(QStringLiteral("presharedKeys")).toObject(), publicKey));
        m_wgAllowedIps->setText(
            jsonStringList(peer.value(QStringLiteral("allowedIps"))).join(QStringLiteral(", ")));
        m_wgKeepalive->setValue(jsonInt(peer.value(QStringLiteral("persistentKeepalive"))));
    }
    m_awgBindInterface->setText(jsonString(config, QStringLiteral("bindInterface")));

    // OpenVPN
    const QJsonObject tls = config.value(QStringLiteral("tls")).toObject();
    m_ovpnServer->setText(jsonString(config, QStringLiteral("server")));
    m_ovpnPort->setValue(jsonInt(config.value(QStringLiteral("port")), 1194));
    const int networkIndex =
        m_ovpnNetwork->findData(jsonString(config, QStringLiteral("network"), QStringLiteral("udp")));
    m_ovpnNetwork->setCurrentIndex(networkIndex >= 0 ? networkIndex : 0);
    m_ovpnServerName->setText(jsonString(tls, QStringLiteral("serverName")));
    m_ovpnUsername->setText(jsonString(m_secrets, QStringLiteral("username")));
    m_ovpnPassword->setText(jsonString(m_secrets, QStringLiteral("password")));
    m_ovpnCa->setPlainText(jsonString(tls, QStringLiteral("ca")));
    m_ovpnCert->setPlainText(jsonString(tls, QStringLiteral("clientCertificate")));
    m_ovpnKey->setPlainText(jsonString(m_secrets, QStringLiteral("clientKey")));
    m_ovpnFingerprints->setText(
        jsonStringList(tls.value(QStringLiteral("peerFingerprint"))).join(QStringLiteral(", ")));
    const QJsonObject wrap = config.value(QStringLiteral("controlWrap")).toObject();
    const int wrapIndex = m_ovpnWrapType->findData(jsonString(wrap, QStringLiteral("type")));
    m_ovpnWrapType->setCurrentIndex(wrapIndex >= 0 ? wrapIndex : 0);
    const int directionIndex =
        m_ovpnWrapDirection->findData(jsonString(wrap, QStringLiteral("direction")));
    m_ovpnWrapDirection->setCurrentIndex(directionIndex >= 0 ? directionIndex : 0);
    m_ovpnWrapKey->setPlainText(jsonString(m_secrets, QStringLiteral("controlWrapKey")));
    m_ovpnDataCiphers->setText(
        jsonStringList(config.value(QStringLiteral("dataCiphers"))).join(QLatin1Char(':')));
    m_ovpnAuth->setText(jsonString(config, QStringLiteral("auth")));

    // Proxies
    m_proxyServer->setText(jsonString(config, QStringLiteral("server")));
    m_proxyPort->setValue(jsonInt(config.value(QStringLiteral("port")), 443));
    m_proxyCredential->setText(c.type == ConnectionType::Shadowsocks || c.type == ConnectionType::Trojan
                                       || c.type == ConnectionType::Hysteria2
                                   ? jsonString(m_secrets, QStringLiteral("password"))
                                   : jsonString(m_secrets, QStringLiteral("uuid")));
    m_proxyMethod->setText(jsonString(config, QStringLiteral("method")));
    m_proxyFlow->setText(jsonString(config, QStringLiteral("flow")));
    m_proxyCipher->setText(jsonString(config, QStringLiteral("cipher")));
    m_proxyAlterId->setValue(jsonInt(config.value(QStringLiteral("alterId"))));
    const QJsonObject obfs = config.value(QStringLiteral("obfs")).toObject();
    m_proxyObfs->setText(jsonString(obfs, QStringLiteral("type")));
    m_proxyObfsPassword->setText(jsonString(m_secrets, QStringLiteral("obfsPassword")));
    m_proxyTls->setChecked(tls.value(QStringLiteral("enabled")).toBool(false));
    m_proxyServerName->setText(jsonString(tls, QStringLiteral("serverName")));
    m_proxyFingerprint->setText(
        jsonString(tls.value(QStringLiteral("utls")).toObject(), QStringLiteral("fingerprint")));
    m_proxyInsecure->setChecked(tls.value(QStringLiteral("insecure")).toBool(false));
    const QJsonObject transport = config.value(QStringLiteral("transport")).toObject();
    const QString transportType = jsonString(transport, QStringLiteral("type"), QStringLiteral("tcp"));
    const int transportIndex = m_proxyTransport->findData(transportType);
    m_proxyTransport->setCurrentIndex(transportIndex >= 0 ? transportIndex : 0);
    m_proxyPath->setText(jsonString(transport, QStringLiteral("path")));
    const QJsonValue hostValue = transport.value(QStringLiteral("host"));
    m_proxyHost->setText(hostValue.isArray()
                             ? jsonStringList(hostValue).join(QStringLiteral(","))
                             : hostValue.toString());
    m_proxyServiceName->setText(jsonString(transport, QStringLiteral("serviceName")));

    if (m_isNew) {
        if (m_ovpnPort->value() == 0)
            m_ovpnPort->setValue(1194);
        if (m_proxyPort->value() == 0)
            m_proxyPort->setValue(443);
    }
}

void ConnectionDialog::accept()
{
    const QString name = m_name->text().trimmed();
    if (name.isEmpty()) {
        QMessageBox::warning(this, windowTitle(),
                             I18n::t("Enter a connection name.", "Введите название подключения."));
        return;
    }

    const ConnectionType type = selectedType();
    QJsonObject config = m_connection.config;
    QJsonObject secrets = m_secrets;

    if (type == ConnectionType::WireGuard || type == ConnectionType::AmneziaWG) {
        const QStringList addresses = linesOf(m_wgAddresses);
        if (addresses.isEmpty()) {
            QMessageBox::warning(this, windowTitle(),
                                 I18n::t("Enter at least one interface address.",
                                         "Введите хотя бы один адрес интерфейса."));
            return;
        }
        for (const QString& address : addresses) {
            if (!IpAddress::parse(address).has_value()
                && !IpAddress::parseCidr(address).has_value()) {
                QMessageBox::warning(
                    this, windowTitle(),
                    I18n::t("Invalid interface address: %1", "Неверный адрес интерфейса: %1")
                        .arg(address));
                return;
            }
        }
        const QString privateKey = m_wgPrivateKey->text().trimmed();
        const QString bindInterface = m_awgBindInterface->text().trimmed();
        if (privateKey.isEmpty() && !(type == ConnectionType::AmneziaWG && !bindInterface.isEmpty())) {
            QMessageBox::warning(this, windowTitle(),
                                 I18n::t("Enter the private key.", "Введите приватный ключ."));
            return;
        }
        const QString endpoint = m_wgEndpoint->text().trimmed();
        const QString publicKey = m_wgPublicKey->text().trimmed();
        if (endpoint.isEmpty() || publicKey.isEmpty() || m_wgPort->value() <= 0) {
            QMessageBox::warning(
                this, windowTitle(),
                I18n::t("Enter the peer endpoint, port and public key.",
                        "Введите адрес пира, порт и публичный ключ."));
            return;
        }

        QJsonArray peers;
        QJsonObject peer{{QStringLiteral("endpoint"), endpoint},
                         {QStringLiteral("port"), m_wgPort->value()},
                         {QStringLiteral("publicKey"), publicKey}};
        QStringList allowed = splitTokens(m_wgAllowedIps->text());
        if (allowed.isEmpty())
            allowed = {QStringLiteral("0.0.0.0/0"), QStringLiteral("::/0")};
        peer.insert(QStringLiteral("allowedIps"), QJsonArray::fromStringList(allowed));
        if (m_wgKeepalive->value() > 0)
            peer.insert(QStringLiteral("persistentKeepalive"), m_wgKeepalive->value());
        peers.append(peer);
        const QJsonArray existingPeers = config.value(QStringLiteral("peers")).toArray();
        for (int i = 1; i < existingPeers.size(); ++i)
            peers.append(existingPeers.at(i));

        config.insert(QStringLiteral("addresses"), QJsonArray::fromStringList(addresses));
        config.insert(QStringLiteral("peers"), peers);
        const QStringList dns = splitTokens(m_wgDns->text());
        if (dns.isEmpty())
            config.remove(QStringLiteral("dns"));
        else
            config.insert(QStringLiteral("dns"), QJsonArray::fromStringList(dns));
        if (m_wgMtu->value() > 0)
            config.insert(QStringLiteral("mtu"), m_wgMtu->value());
        else
            config.remove(QStringLiteral("mtu"));
        if (m_wgListenPort->value() > 0)
            config.insert(QStringLiteral("listenPort"), m_wgListenPort->value());
        else
            config.remove(QStringLiteral("listenPort"));
        if (type == ConnectionType::AmneziaWG) {
            if (bindInterface.isEmpty())
                config.remove(QStringLiteral("bindInterface"));
            else
                config.insert(QStringLiteral("bindInterface"), bindInterface);
        } else {
            config.remove(QStringLiteral("bindInterface"));
        }

        secrets.insert(QStringLiteral("privateKey"), privateKey);
        QJsonObject preshared = secrets.value(QStringLiteral("presharedKeys")).toObject();
        const QString psk = m_wgPresharedKey->text().trimmed();
        if (psk.isEmpty())
            preshared.remove(publicKey);
        else
            preshared.insert(publicKey, psk);
        if (preshared.isEmpty())
            secrets.remove(QStringLiteral("presharedKeys"));
        else
            secrets.insert(QStringLiteral("presharedKeys"), preshared);
    } else if (type == ConnectionType::OpenVPN) {
        const QString server = m_ovpnServer->text().trimmed();
        if (server.isEmpty() || m_ovpnPort->value() <= 0) {
            QMessageBox::warning(this, windowTitle(),
                                 I18n::t("Enter the server and port.", "Введите сервер и порт."));
            return;
        }
        config.insert(QStringLiteral("mode"), QStringLiteral("tls"));
        config.insert(QStringLiteral("server"), server);
        config.insert(QStringLiteral("port"), m_ovpnPort->value());
        config.insert(QStringLiteral("network"), m_ovpnNetwork->currentData().toString());

        QJsonObject tls = config.value(QStringLiteral("tls")).toObject();
        const QString serverName = m_ovpnServerName->text().trimmed();
        if (serverName.isEmpty()) {
            tls.remove(QStringLiteral("serverName"));
        } else {
            tls.insert(QStringLiteral("serverName"), serverName);
            if (!tls.contains(QStringLiteral("serverNameType")))
                tls.insert(QStringLiteral("serverNameType"), QStringLiteral("name"));
        }
        const QString ca = m_ovpnCa->toPlainText().trimmed();
        if (ca.isEmpty())
            tls.remove(QStringLiteral("ca"));
        else
            tls.insert(QStringLiteral("ca"), ca);
        const QString cert = m_ovpnCert->toPlainText().trimmed();
        if (cert.isEmpty())
            tls.remove(QStringLiteral("clientCertificate"));
        else
            tls.insert(QStringLiteral("clientCertificate"), cert);
        const QStringList fingerprints = splitTokens(m_ovpnFingerprints->text());
        if (fingerprints.isEmpty())
            tls.remove(QStringLiteral("peerFingerprint"));
        else
            tls.insert(QStringLiteral("peerFingerprint"), QJsonArray::fromStringList(fingerprints));
        config.insert(QStringLiteral("tls"), tls);

        const QString username = m_ovpnUsername->text().trimmed();
        if (username.isEmpty())
            secrets.remove(QStringLiteral("username"));
        else
            secrets.insert(QStringLiteral("username"), username);
        const QString password = m_ovpnPassword->text();
        if (password.isEmpty())
            secrets.remove(QStringLiteral("password"));
        else
            secrets.insert(QStringLiteral("password"), password);
        const QString clientKey = m_ovpnKey->toPlainText().trimmed();
        if (clientKey.isEmpty())
            secrets.remove(QStringLiteral("clientKey"));
        else
            secrets.insert(QStringLiteral("clientKey"), clientKey);

        const QString wrapType = m_ovpnWrapType->currentData().toString();
        if (wrapType.isEmpty()) {
            config.remove(QStringLiteral("controlWrap"));
            secrets.remove(QStringLiteral("controlWrapKey"));
        } else {
            QJsonObject wrap{{QStringLiteral("type"), wrapType}};
            const QString direction = m_ovpnWrapDirection->currentData().toString();
            if (!direction.isEmpty())
                wrap.insert(QStringLiteral("direction"), direction);
            config.insert(QStringLiteral("controlWrap"), wrap);
            const QString wrapKey = m_ovpnWrapKey->toPlainText().trimmed();
            if (wrapKey.isEmpty())
                secrets.remove(QStringLiteral("controlWrapKey"));
            else
                secrets.insert(QStringLiteral("controlWrapKey"), wrapKey);
        }
        const QStringList ciphers = splitTokens(m_ovpnDataCiphers->text().replace(QLatin1Char(':'),
                                                                                  QLatin1Char(' ')));
        if (ciphers.isEmpty())
            config.remove(QStringLiteral("dataCiphers"));
        else
            config.insert(QStringLiteral("dataCiphers"), QJsonArray::fromStringList(ciphers));
        const QString auth = m_ovpnAuth->text().trimmed();
        if (auth.isEmpty())
            config.remove(QStringLiteral("auth"));
        else
            config.insert(QStringLiteral("auth"), auth);
    } else {
        const QString server = m_proxyServer->text().trimmed();
        if (server.isEmpty() || m_proxyPort->value() <= 0) {
            QMessageBox::warning(this, windowTitle(),
                                 I18n::t("Enter the server and port.", "Введите сервер и порт."));
            return;
        }
        const QString credential = m_proxyCredential->text().trimmed();
        if (credential.isEmpty()) {
            QMessageBox::warning(this, windowTitle(),
                                 I18n::t("Enter the UUID or password.", "Введите UUID или пароль."));
            return;
        }
        config.insert(QStringLiteral("server"), server);
        config.insert(QStringLiteral("port"), m_proxyPort->value());
        if (type == ConnectionType::Shadowsocks) {
            const QString method = m_proxyMethod->text().trimmed();
            if (method.isEmpty()) {
                QMessageBox::warning(this, windowTitle(),
                                     I18n::t("Enter the Shadowsocks method.",
                                             "Введите метод Shadowsocks."));
                return;
            }
            config.insert(QStringLiteral("method"), method);
            secrets.insert(QStringLiteral("password"), credential);
        } else {
            secrets.insert(type == ConnectionType::Trojan || type == ConnectionType::Hysteria2
                               ? QStringLiteral("password")
                               : QStringLiteral("uuid"),
                           credential);
        }
        if (type == ConnectionType::Vless) {
            if (m_proxyFlow->text().trimmed().isEmpty())
                config.remove(QStringLiteral("flow"));
            else
                config.insert(QStringLiteral("flow"), m_proxyFlow->text().trimmed());
        }
        if (type == ConnectionType::Vmess) {
            const QString cipher = m_proxyCipher->text().trimmed();
            config.insert(QStringLiteral("cipher"),
                          cipher.isEmpty() ? QStringLiteral("auto") : cipher);
            config.insert(QStringLiteral("alterId"), m_proxyAlterId->value());
        }

        QJsonObject tls = config.value(QStringLiteral("tls")).toObject();
        tls.insert(QStringLiteral("enabled"), m_proxyTls->isChecked());
        const QString serverName = m_proxyServerName->text().trimmed();
        if (serverName.isEmpty())
            tls.remove(QStringLiteral("serverName"));
        else
            tls.insert(QStringLiteral("serverName"), serverName);
        if (m_proxyInsecure->isChecked())
            tls.insert(QStringLiteral("insecure"), true);
        else
            tls.remove(QStringLiteral("insecure"));
        const QString fingerprint = m_proxyFingerprint->text().trimmed();
        if (fingerprint.isEmpty())
            tls.remove(QStringLiteral("utls"));
        else
            tls.insert(QStringLiteral("utls"), QJsonObject{{QStringLiteral("enabled"), true},
                                                           {QStringLiteral("fingerprint"), fingerprint}});
        if (type == ConnectionType::Hysteria2) {
            const QString obfsType = m_proxyObfs->text().trimmed();
            if (obfsType.isEmpty()) {
                config.remove(QStringLiteral("obfs"));
                secrets.remove(QStringLiteral("obfsPassword"));
            } else {
                config.insert(QStringLiteral("obfs"), QJsonObject{{QStringLiteral("type"), obfsType}});
                const QString obfsPassword = m_proxyObfsPassword->text();
                if (obfsPassword.isEmpty())
                    secrets.remove(QStringLiteral("obfsPassword"));
                else
                    secrets.insert(QStringLiteral("obfsPassword"), obfsPassword);
            }
        }
        if (type == ConnectionType::Hysteria2)
            tls.insert(QStringLiteral("enabled"), true);
        config.insert(QStringLiteral("tls"), tls);

        if (type == ConnectionType::Hysteria2) {
            // Hysteria2 is QUIC-based and has no separate stream transport.
            config.remove(QStringLiteral("transport"));
        } else {
            const QString transportType = m_proxyTransport->currentData().toString();
            if (transportType.isEmpty() || transportType == QStringLiteral("tcp")) {
                config.remove(QStringLiteral("transport"));
            } else {
                QJsonObject transport{{QStringLiteral("type"), transportType}};
                if (transportType == QStringLiteral("ws")) {
                    const QString path = m_proxyPath->text().trimmed();
                    transport.insert(QStringLiteral("path"),
                                     path.isEmpty() ? QStringLiteral("/") : path);
                    if (!m_proxyHost->text().trimmed().isEmpty())
                        transport.insert(QStringLiteral("host"), m_proxyHost->text().trimmed());
                } else if (transportType == QStringLiteral("http")) {
                    const QString path = m_proxyPath->text().trimmed();
                    transport.insert(QStringLiteral("path"),
                                     path.isEmpty() ? QStringLiteral("/") : path);
                    if (!m_proxyHost->text().trimmed().isEmpty())
                        transport.insert(QStringLiteral("host"), m_proxyHost->text().trimmed());
                } else if (transportType == QStringLiteral("httpupgrade")) {
                    const QString path = m_proxyPath->text().trimmed();
                    transport.insert(QStringLiteral("path"),
                                     path.isEmpty() ? QStringLiteral("/") : path);
                    if (!m_proxyHost->text().trimmed().isEmpty())
                        transport.insert(QStringLiteral("host"), m_proxyHost->text().trimmed());
                } else if (transportType == QStringLiteral("grpc")) {
                    transport.insert(QStringLiteral("serviceName"),
                                     m_proxyServiceName->text().trimmed());
                }
                config.insert(QStringLiteral("transport"), transport);
            }
        }
    }

    m_connection.name = name;
    m_connection.type = type;
    m_connection.enabled = m_enabled->isChecked();
    m_connection.config = config;
    m_connection.secrets = {};
    m_secrets = secrets;
    QDialog::accept();
}

// ---------------------------------------------------------------------------
// TextImportDialog
// ---------------------------------------------------------------------------

TextImportDialog::TextImportDialog(QWidget* parent)
    : QDialog(parent)
{
    setWindowTitle(I18n::t("Import from text", "Импорт из текста"));
    setMinimumSize(620, 420);
    auto* layout = new QVBoxLayout(this);
    auto* form = new QFormLayout;
    m_name = new QLineEdit(this);
    m_name->setPlaceholderText(I18n::t("Optional name prefix", "Необязательное имя"));
    form->addRow(I18n::t("Name", "Название"), m_name);
    layout->addLayout(form);
    m_text = new QPlainTextEdit(this);
    m_text->setPlaceholderText(I18n::t(
        "Paste WireGuard/AmneziaWG .conf, OpenVPN .ovpn, a vless:// / vmess:// / trojan:// / ss:// / "
        "hysteria2:// link, a base64 subscription body or a sing-box/Xray JSON configuration.",
        "Вставьте WireGuard/AmneziaWG .conf, OpenVPN .ovpn, ссылку vless:// / vmess:// / trojan:// / "
        "ss:// / hysteria2://, тело base64-подписки или JSON-конфигурацию sing-box/Xray."));
    layout->addWidget(m_text, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    translateDialogButtons(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}

QString TextImportDialog::text() const
{
    return m_text->toPlainText();
}

QString TextImportDialog::name() const
{
    return m_name->text().trimmed();
}

} // namespace vpn
