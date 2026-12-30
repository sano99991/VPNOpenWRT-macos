#include "mainwindow.h"

#include "autostart.h"
#include "dialogs.h"
#include "errors.h"
#include "i18n.h"
#include "icons.h"
#include "latencyprobe.h"
#include "localnetworkfix.h"
#include "logger.h"
#include "networkdetect.h"
#include "profileio.h"
#include "ruleengine.h"
#include "selfdiag.h"
#include "singboxconfig.h"
#include "sitesettings.h"
#include "subscriptioncompat.h"

#ifdef Q_OS_WIN
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#endif
#include <string>

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QCursor>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QTimer>
#include <QUrl>
#include <QUuid>

#include <algorithm>
#include <utility>

namespace vpn {
namespace {

constexpr int kClashPort = 19090;

const char kCustomSitePrefix[] = "custom:";

QString customSiteKey(const QString& domain)
{
    return QString::fromLatin1(kCustomSitePrefix) + domain;
}

QString customSiteDomain(const QString& key)
{
    static const int prefixLength = static_cast<int>(sizeof(kCustomSitePrefix) - 1);
    return key.startsWith(QLatin1String(kCustomSitePrefix)) ? key.mid(prefixLength) : QString();
}

QString formatBytes(qint64 bytes)
{
    static const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    if (unit == 0)
        return QStringLiteral("%1 %2").arg(bytes).arg(QString::fromLatin1(units[unit]));
    return QStringLiteral("%1 %2").arg(value, 0, 'f', 1).arg(QString::fromLatin1(units[unit]));
}

QTableWidgetItem* readOnlyItem(const QString& text)
{
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}

QString shortUuid()
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).left(8);
}

// Downloads a subscription body with a 20 second timeout. Returns an empty
// string and fills error on failure. Must be called from the GUI thread.
QString downloadText(const QUrl& url, QString* error)
{
    QNetworkAccessManager network;
    QNetworkRequest request(url);
    const QHash<QByteArray, QByteArray> headers =
        vpn::SubscriptionCompat::headers(I18n::language());
    for (auto it = headers.constBegin(); it != headers.constEnd(); ++it)
        request.setRawHeader(it.key(), it.value());
    QNetworkReply* reply = network.get(request);
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    timer.start(20000);
    loop.exec();
    if (!reply->isFinished()) {
        reply->abort();
        reply->deleteLater();
        if (error)
            *error = I18n::t("The subscription server did not respond in time.",
                             "Сервер подписки не ответил вовремя.");
        return {};
    }
    if (reply->error() != QNetworkReply::NoError) {
        if (error)
            *error = reply->errorString();
        reply->deleteLater();
        return {};
    }
    const QString body = QString::fromUtf8(reply->readAll());
    reply->deleteLater();
    return body;
}

bool isHttpUrl(const QUrl& url)
{
    return url.isValid()
        && (url.scheme() == QStringLiteral("http") || url.scheme() == QStringLiteral("https"));
}

QString subscriptionLimitMessage()
{
    return I18n::t(
        "The subscription provider returned a notice instead of servers "
        "(device limit or inactive subscription).\n"
        "Remove unused devices/subscriptions in your provider account, then update servers again.",
        "Провайдер подписки вернул уведомление вместо серверов: достигнут лимит устройств "
        "или подписка не активна.\n"
        "Удалите лишние устройства/подписки в кабинете провайдера и нажмите «Обновить серверы» ещё раз.");
}

bool isAdminRequiredError(const QString& detail)
{
    const QString lower = detail.toLower();
    return lower.contains(QStringLiteral("access is denied"))
        || lower.contains(QStringLiteral("configure tun interface"))
        || lower.contains(QStringLiteral("permission denied"))
        || lower.contains(QStringLiteral("operation not permitted"))
        || lower.contains(QStringLiteral("need root"))
        || lower.contains(QStringLiteral("sudo"));
}

QString friendlyCoreError(const QString& detail)
{
    if (isAdminRequiredError(detail)) {
#ifdef Q_OS_MAC
        return I18n::t(
            "Creating a TUN interface on macOS requires administrator rights for sing-box. "
            "Enter your macOS account password in the authorization dialog and try again; "
            "the application is not restarted and keeps your settings and keys.",
            "Для создания TUN-интерфейса в macOS ядру sing-box нужны права администратора. "
            "Введите пароль учётной записи macOS в окне авторизации и повторите запуск: "
            "приложение не перезапускается, настройки и ключи остаются на месте.");
#else
        return I18n::t(
            "Creating a TUN adapter requires administrator rights. "
            "Close the app and press “Run as administrator”, then enable routing again.",
            "Для создания TUN-адаптера нужны права администратора. "
            "Закройте приложение, запустите его от имени администратора и снова включите маршрутизацию.");
#endif
    }
    return detail;
}

} // namespace

MainWindow::MainWindow(AppPaths paths, QWidget* parent)
    : QMainWindow(parent)
    , m_paths(std::move(paths))
    , m_store(m_paths)
    , m_core(new CoreProcess(this))
{
    setWindowTitle(QStringLiteral("VPNOpenWRT"));
    setWindowIcon(makeAppIcon(IconState::Off));
    resize(1120, 740);
    setMinimumSize(960, 640);

    Logger::instance().setFile(m_paths.logPath());
    loadCatalogAndLists();

    QString error;
    if (!m_store.load(m_catalog.ids(), &error)) {
        Logger::instance().error(QStringLiteral("state load failed: %1").arg(error));
        QMessageBox::critical(this, QStringLiteral("VPNOpenWRT"),
                              I18n::t("Failed to load the application state:\n%1",
                                      "Не удалось загрузить состояние приложения:\n%1")
                                  .arg(error));
    }
    for (const QString& warning : m_store.warnings())
        Logger::instance().warn(QStringLiteral("state: %1").arg(warning));

    const AppSettings& settings = m_store.state().settings;
    I18n::setLanguage(settings.resolvedLanguage());
    Logger::instance().setLevel(logLevelFromId(settings.logLevel));
    Logger::instance().info(
        QStringLiteral("VPNOpenWRT 1.0.0: %1").arg(settings.resolvedLanguage()));

    buildTray();
    buildUi();

    m_statusLabel = new QLabel(this);
    statusBar()->addPermanentWidget(m_statusLabel);

    connect(m_core, &CoreProcess::stateChanged, this, &MainWindow::onCoreStateChanged);
    connect(m_core, &CoreProcess::trafficUpdated, this, &MainWindow::onTrafficUpdated);
    connect(m_core, &CoreProcess::delayResult, this, &MainWindow::onDelayResult);
    m_logFlushTimer.setSingleShot(true);
    m_logFlushTimer.setInterval(250);
    connect(&m_logFlushTimer, &QTimer::timeout, this, &MainWindow::flushPendingLogs);

    m_heartbeatTimer.start();
    auto* heartbeat = new QTimer(this);
    heartbeat->setInterval(1000);
    connect(heartbeat, &QTimer::timeout, this, [this]() {
        const qint64 lag = m_heartbeatTimer.elapsed() - 1000;
        m_heartbeatTimer.start();
        if (lag > m_maxEventLoopLagMs)
            m_maxEventLoopLagMs = lag;
        if (lag > 5000) {
            Logger::instance().warn(
                QStringLiteral("self-diagnostics: UI event loop was blocked for %1 ms; cleaning stale TUN")
                    .arg(lag));
            cleanupStaleTun(QStringLiteral("vpnopenwrt"), false);
        }
    });
    heartbeat->start();

    m_watchdogTimer.setInterval(60000);
    connect(&m_watchdogTimer, &QTimer::timeout, this, [this]() {
        if (m_core->isActive()) {
            const SelfDiagnosticsReport report =
                collectSelfDiagnostics(m_paths, QStringLiteral("Running"), QString(),
                                       m_coreStarts, m_lastApplyMs, m_maxEventLoopLagMs);
            Logger::instance().info(QStringLiteral("self-diagnostics snapshot:\n%1").arg(report.text));
        }
    });
    m_watchdogTimer.start();
    connect(qApp, &QCoreApplication::aboutToQuit, this, [this]() {
        if (m_core->isActive())
            m_core->stop();
    });

    refreshAll();
    updateTray();
}

void MainWindow::loadCatalogAndLists()
{
    QString error;
    m_catalog = ListCatalog::load(StateStore::loadResourceJson(QStringLiteral(":/defaults/lists.catalog.json")),
                                  &error);
    if (!error.isEmpty())
        Logger::instance().warn(QStringLiteral("catalog: %1").arg(error));
    error.clear();
    m_lists = MaterializedLists::load(
        StateStore::loadResourceJson(QStringLiteral(":/defaults/lists.materialized.json")), &error);
    if (!error.isEmpty())
        Logger::instance().warn(QStringLiteral("lists: %1").arg(error));
}

void MainWindow::buildTray()
{
#ifdef Q_OS_ANDROID
    // Android TV has no system tray; the main window is the only entry point.
    m_tray = nullptr;
    return;
#endif
    m_tray = new QSystemTrayIcon(this);
    auto* menu = new QMenu(this);
    m_trayOpenAction = menu->addAction(I18n::t("Open", "Открыть"));
    m_trayToggleAction = menu->addAction(I18n::t("Enable routing", "Включить маршрутизацию"));
    menu->addSeparator();
    m_trayQuitAction = menu->addAction(I18n::t("Exit", "Выход"));
    connect(m_trayOpenAction, &QAction::triggered, this, &MainWindow::showWindow);
    connect(m_trayToggleAction, &QAction::triggered, this, [this]() {
#ifndef Q_OS_MAC
        if (m_permissionError && m_core->state() == CoreProcess::State::Error)
            relaunchElevated();
        else
#endif
            toggleRouting();
    });
    connect(m_trayQuitAction, &QAction::triggered, this, &MainWindow::quitApplication);
    m_tray->setContextMenu(menu);
    m_tray->setIcon(makeAppIcon(IconState::Off));
    m_tray->setToolTip(QStringLiteral("VPNOpenWRT"));
    connect(m_tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
                    showWindow();
            });
    if (QSystemTrayIcon::isSystemTrayAvailable())
        m_tray->show();
}

void MainWindow::buildUi()
{
    auto* central = new QWidget(this);
    auto* layout = new QHBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* sidebar = new QListWidget(central);
    sidebar->setFixedWidth(210);
    sidebar->setObjectName(QStringLiteral("sidebar"));
#ifdef Q_OS_ANDROID
    sidebar->setStyleSheet(QStringLiteral(
        "QListWidget#sidebar { background: #1f2937; color: #e5e7eb; border: none; font-size: 18px; "
        "outline: 0; padding-top: 10px; }"
        "QListWidget#sidebar::item { padding: 20px 22px; }"
        "QListWidget#sidebar::item:selected { background: #374151; color: #ffffff; }"
        "QListWidget#sidebar::item:hover { background: #2b3544; }"));
#else
    sidebar->setStyleSheet(QStringLiteral(
        "QListWidget#sidebar { background: #1f2937; color: #e5e7eb; border: none; font-size: 14px; "
        "outline: 0; padding-top: 8px; }"
        "QListWidget#sidebar::item { padding: 14px 18px; }"
        "QListWidget#sidebar::item:selected { background: #374151; color: #ffffff; }"
        "QListWidget#sidebar::item:hover { background: #2b3544; }"));
#endif
    sidebar->addItem(I18n::t("Home", "Главная"));
    sidebar->addItem(I18n::t("Rules", "Правила"));
    sidebar->addItem(I18n::t("Connections", "Подключения"));
    sidebar->addItem(I18n::t("Log", "Журнал"));
    sidebar->addItem(I18n::t("Settings", "Настройки"));

    auto* pages = new QStackedWidget(central);
    m_sidebar = sidebar;
    m_pages = pages;
    pages->addWidget(buildHomePage());
    pages->addWidget(buildRulesPage());
    pages->addWidget(buildConnectionsPage());
    pages->addWidget(buildLogPage());
    pages->addWidget(buildSettingsPage());
    connect(sidebar, &QListWidget::currentRowChanged, this, [this](int row) { showPage(row); });
    sidebar->setCurrentRow(0);

    layout->addWidget(sidebar);
    layout->addWidget(pages, 1);
    setCentralWidget(central);
}

void MainWindow::rebuildUi()
{
    m_logView = nullptr;
    m_logFilter = nullptr;
    m_siteChecks.clear();
    buildUi();
    refreshAll();
}

void MainWindow::showPage(int index)
{
    const bool logVisible = index == 3;
    if (logVisible) {
        connect(&Logger::instance(), &Logger::messageLogged, this, &MainWindow::appendLogEntry,
                Qt::UniqueConnection);
    } else {
        disconnect(&Logger::instance(), &Logger::messageLogged, this, &MainWindow::appendLogEntry);
        m_pendingLogText.clear();
        m_logFlushTimer.stop();
    }
    if (m_pages && index >= 0 && index < m_pages->count()
        && m_pages->currentIndex() != index)
        m_pages->setCurrentIndex(index);
    if (m_sidebar && m_sidebar->currentRow() != index)
        m_sidebar->setCurrentRow(index);
    if (logVisible)
        refreshLog();
}

// ---------------------------------------------------------------------------
// Home page
// ---------------------------------------------------------------------------

QWidget* MainWindow::buildHomePage()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(28, 24, 28, 24);
    layout->setSpacing(12);

    auto* title = new QLabel(I18n::t("Home", "Главная"), page);
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 600;"));
    layout->addWidget(title);

    m_routeButton = new QPushButton(page);
    m_routeButton->setMinimumHeight(58);
    m_routeButton->setCursor(Qt::PointingHandCursor);
    connect(m_routeButton, &QPushButton::clicked, this, [this]() {
#ifndef Q_OS_MAC
        if (m_permissionError && m_core->state() == CoreProcess::State::Error)
            relaunchElevated();
        else
#endif
            toggleRouting();
    });
    layout->addWidget(m_routeButton);

    m_routeStatusLabel = new QLabel(page);
    m_routeStatusLabel->setWordWrap(true);
    layout->addWidget(m_routeStatusLabel);

    auto* quickGroup = new QGroupBox(I18n::t("Quick start", "Быстрый старт"), page);
    auto* quickLayout = new QVBoxLayout(quickGroup);
    quickLayout->setSpacing(8);
    m_homeGuideLabel = new QLabel(quickGroup);
    m_homeGuideLabel->setWordWrap(true);
    quickLayout->addWidget(m_homeGuideLabel);
    auto* quickButtons = new QHBoxLayout;
    m_addAllButton = new QPushButton(quickGroup);
    m_addAllButton->setMinimumHeight(40);
    m_addAllButton->setCursor(Qt::PointingHandCursor);
    m_addAllButton->setStyleSheet(QStringLiteral(
        "QPushButton { background: #2563eb; color: white; font-size: 14px; font-weight: 600; "
        "border: none; border-radius: 6px; padding: 8px 16px; } "
        "QPushButton:hover { background: #1d4ed8; } "
        "QPushButton:disabled { background: #9ca3af; }"));
    connect(m_addAllButton, &QPushButton::clicked, this, &MainWindow::addAllServers);
    m_chooseSitesButton = new QPushButton(I18n::t("Choose sites for VPN...", "Выбрать сайты для VPN..."), quickGroup);
    m_chooseSitesButton->setMinimumHeight(40);
    m_chooseSitesButton->setCursor(Qt::PointingHandCursor);
    connect(m_chooseSitesButton, &QPushButton::clicked, this, [this]() { showPage(4); });
    quickButtons->addWidget(m_addAllButton);
    quickButtons->addWidget(m_chooseSitesButton);
    quickButtons->addStretch(1);
    quickLayout->addLayout(quickButtons);
    layout->addWidget(quickGroup);

    auto* profileRow = new QHBoxLayout;
    profileRow->addWidget(new QLabel(I18n::t("Active profile:", "Активный профиль:"), page));
    m_homeProfileCombo = new QComboBox(page);
    m_homeProfileCombo->setMinimumWidth(280);
    connect(m_homeProfileCombo, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this](int index) {
                if (m_updatingUi || index < 0)
                    return;
                onActiveProfileChanged(m_homeProfileCombo->itemData(index).toString());
            });
    profileRow->addWidget(m_homeProfileCombo);
    profileRow->addStretch(1);
    layout->addLayout(profileRow);

    m_coreStateLabel = new QLabel(page);
    m_coreStateLabel->setWordWrap(true);
    layout->addWidget(m_coreStateLabel);

    m_trafficLabel = new QLabel(page);
    layout->addWidget(m_trafficLabel);

    auto* connTitle = new QLabel(I18n::t("Connections", "Подключения"), page);
    connTitle->setStyleSheet(QStringLiteral("font-weight: 600; margin-top: 6px;"));
    layout->addWidget(connTitle);

    m_homeConnTable = new QTableWidget(0, 5, page);
    m_homeConnTable->setHorizontalHeaderLabels(
        {I18n::t("Name", "Название"), I18n::t("Type", "Тип"), I18n::t("Enabled", "Включено"),
         I18n::t("Latency", "Задержка"), I18n::t("Slot", "Слот")});
    m_homeConnTable->horizontalHeader()->setStretchLastSection(true);
    m_homeConnTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_homeConnTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_homeConnTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_homeConnTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_homeConnTable->verticalHeader()->setVisible(false);
    m_homeConnTable->setAlternatingRowColors(true);
    layout->addWidget(m_homeConnTable, 1);

    m_homeNoticeLabel = new QLabel(page);
    m_homeNoticeLabel->setWordWrap(true);
    m_homeNoticeLabel->setStyleSheet(QStringLiteral("color: #92400e;"));
    layout->addWidget(m_homeNoticeLabel);

    return page;
}

void MainWindow::refreshHome()
{
    if (!m_routeButton)
        return;
    AppState& state = m_store.state();
    const AppSettings& settings = state.settings;
    const QString lang = I18n::language();

    m_updatingUi = true;
    m_homeProfileCombo->clear();
    for (const RoutingProfile& profile : state.profiles)
        m_homeProfileCombo->addItem(profile.name.display(lang), profile.id);
    const int profileIndex = m_homeProfileCombo->findData(state.activeProfileId);
    if (profileIndex >= 0)
        m_homeProfileCombo->setCurrentIndex(profileIndex);
    m_updatingUi = false;

    const CoreProcess::State coreState = m_core->state();
    QString buttonText;
    QString buttonStyle;
    if (coreState == CoreProcess::State::Starting) {
        buttonText = I18n::t("Starting the core...", "Запуск ядра...");
        buttonStyle = QStringLiteral(
            "QPushButton { background: #d97706; color: white; font-size: 16px; font-weight: 600; "
            "border: none; border-radius: 8px; }");
    } else if (coreState == CoreProcess::State::Running) {
        buttonText = I18n::t("Disable routing", "Выключить маршрутизацию");
        buttonStyle = QStringLiteral(
            "QPushButton { background: #dc2626; color: white; font-size: 16px; font-weight: 600; "
            "border: none; border-radius: 8px; } QPushButton:hover { background: #b91c1c; }");
    } else if (coreState == CoreProcess::State::Error && m_permissionError) {
        buttonText = I18n::t("Run as administrator", "Запустить от имени администратора");
        buttonStyle = QStringLiteral(
            "QPushButton { background: #2563eb; color: white; font-size: 16px; font-weight: 600; "
            "border: none; border-radius: 8px; } QPushButton:hover { background: #1d4ed8; }");
    } else if (coreState == CoreProcess::State::Error
               && settings.routingEnabled) {
        buttonText = I18n::t("Retry routing", "Повторить запуск маршрутизации");
        buttonStyle = QStringLiteral(
            "QPushButton { background: #b45309; color: white; font-size: 16px; font-weight: 600; "
            "border: none; border-radius: 8px; } QPushButton:hover { background: #92400e; }");
    } else {
        buttonText = I18n::t("Enable routing", "Включить маршрутизацию");
        buttonStyle = QStringLiteral(
            "QPushButton { background: #16a34a; color: white; font-size: 16px; font-weight: 600; "
            "border: none; border-radius: 8px; } QPushButton:hover { background: #15803d; }");
    }
    m_routeButton->setText(buttonText);
    m_routeButton->setStyleSheet(buttonStyle);
    m_routeButton->setEnabled(coreState != CoreProcess::State::Starting);

    QString statusText;
    switch (coreState) {
    case CoreProcess::State::Running:
        statusText = I18n::t(
            "Routing is active. Sites matched by rules use their VPN connections; all other traffic "
            "goes direct. IPv6 mode: %1.",
            "Маршрутизация включена. Сайты из правил идут через свои VPN-подключения, остальной "
            "трафик — напрямую. Режим IPv6: %1.")
                         .arg(settings.ipv6Mode);
        break;
    case CoreProcess::State::Starting:
        statusText = I18n::t("The sing-box core is starting...", "Ядро sing-box запускается...");
        break;
    case CoreProcess::State::Error:
        statusText = I18n::t("Core error: %1", "Ошибка ядра: %1")
                         .arg(friendlyCoreError(m_core->stateDetail()));
        break;
    case CoreProcess::State::Stopped:
    default:
        statusText = I18n::t("Routing is off: all traffic goes directly.",
                             "Маршрутизация выключена: весь трафик идёт напрямую.");
        break;
    }
    m_routeStatusLabel->setText(statusText);

    QString coreText;
    switch (coreState) {
    case CoreProcess::State::Running:
        coreText = I18n::t("Core: running (Clash API 127.0.0.1:%1)", "Ядро: работает (Clash API 127.0.0.1:%1)")
                       .arg(kClashPort);
        break;
    case CoreProcess::State::Starting:
        coreText = I18n::t("Core: starting", "Ядро: запускается");
        break;
    case CoreProcess::State::Error:
        coreText = I18n::t("Core: error — %1", "Ядро: ошибка — %1")
                       .arg(friendlyCoreError(m_core->stateDetail()));
        break;
    case CoreProcess::State::Stopped:
    default:
        coreText = I18n::t("Core: not running (%1)", "Ядро: не запущено (%1)").arg(resolvedCorePath());
        break;
    }
    m_coreStateLabel->setText(coreText);

    m_trafficLabel->setText(I18n::t("Traffic via core: ↓ %1  ↑ %2", "Трафик через ядро: ↓ %1  ↑ %2")
                                .arg(formatBytes(m_downloadTotal), formatBytes(m_uploadTotal)));

    if (m_addAllButton) {
        if (state.subscriptions.isEmpty())
            m_addAllButton->setText(I18n::t("Add servers for me...", "Добавить серверы за меня..."));
        else
            m_addAllButton->setText(I18n::t("Add all servers (%1)", "Добавить все серверы (подписок: %1)")
                                        .arg(state.subscriptions.size()));
        m_addAllButton->setToolTip(I18n::t(
            "Downloads all servers from your subscriptions, adds only new ones and binds them to the rules.",
            "Скачивает все серверы из ваших подписок, добавляет только новые и привязывает их к правилам."));
    }

    const RoutingProfile* profile = state.activeProfile();
    const SiteSelection selection = profile ? effectiveSiteSelection(*profile) : SiteSelection{};
    if (m_homeGuideLabel) {
        QStringList lines;
        if (state.connections.isEmpty()) {
            lines << I18n::t(
                "1. Press “Add servers for me” — the app downloads all servers from your subscription "
                "(or import files/links on the Connections tab).",
                "1. Нажмите «Добавить серверы за меня» — программа скачает все серверы из вашей подписки "
                "(или импортируйте файлы/ссылки на вкладке «Подключения»).");
            lines << I18n::t(
                "2. In Settings → “Which sites use VPN”, tick the sites you need and press “Save settings”.",
                "2. В «Настройках» → «Для каких сайтов работает VPN» отметьте нужные сайты и нажмите «Сохранить настройки».");
            lines << I18n::t("3. Press “Enable routing”. All other sites stay direct.",
                             "3. Нажмите «Включить маршрутизацию». Остальные сайты останутся напрямую.");
        } else if (selection.isEmpty()) {
            lines << I18n::t(
                "Servers are ready (%1). Open Settings → “Which sites use VPN”, tick the sites you need "
                "and press “Save settings”.",
                "Серверы готовы (%1). Откройте «Настройки» → «Для каких сайтов работает VPN», отметьте нужные "
                "сайты и нажмите «Сохранить настройки».").arg(state.connections.size());
            lines << I18n::t("Then press “Enable routing” — only the selected sites will use VPN.",
                             "Затем нажмите «Включить маршрутизацию» — через VPN пойдут только выбранные сайты.");
        } else {
            QStringList names;
            for (const QString& id : selection.lists) {
                if (const ListInfo* info = m_catalog.find(id))
                    names.append(info->names.display(lang));
                else
                    names.append(id);
            }
            if (names.size() > 6)
                names = names.mid(0, 6) + QStringList{QStringLiteral("…")};
            if (!selection.domains.isEmpty()) {
                QStringList domains = selection.domains.mid(0, 3);
                if (selection.domains.size() > 3)
                    domains.append(QStringLiteral("…"));
                names.append(domains);
            }
            QString connectionName;
            if (profile) {
                for (const Rule& rule : profile->rules) {
                    if (!rule.enabled || rule.target.kind != TargetKind::Connection)
                        continue;
                    const QString bound = state.boundConnectionId(profile->id, rule.target.connectionRef);
                    if (const Connection* connection = state.connection(bound)) {
                        connectionName = connection->name;
                        break;
                    }
                }
            }
            QString line = I18n::t("VPN is configured for: %1.", "VPN настроен для: %1.")
                               .arg(names.join(QStringLiteral(", ")));
            if (!connectionName.isEmpty())
                line += QStringLiteral(" ") + I18n::t("Connection: %1.", "Подключение: %1.").arg(connectionName);
            lines << line;
            lines << I18n::t("Press “Enable routing” to start. Sites that are not in the list stay direct.",
                             "Нажмите «Включить маршрутизацию», чтобы запустить. Сайты не из списка идут напрямую.");
        }
        m_homeGuideLabel->setText(lines.join(QLatin1Char('\n')));
    }

    QHash<QString, QStringList> slotsByConnection;
    if (profile) {
        const auto profileBindings = state.bindings.value(profile->id);
        for (auto it = profileBindings.begin(); it != profileBindings.end(); ++it)
            slotsByConnection[it.value()].append(it.key());
    }

    m_homeConnTable->setRowCount(state.connections.size());
    for (int row = 0; row < state.connections.size(); ++row) {
        const Connection& connection = state.connections.at(row);
        QStringList slotNames = slotsByConnection.value(connection.id);
        std::sort(slotNames.begin(), slotNames.end());
        QStringList slotLabels;
        for (const QString& ref : slotNames) {
            if (profile) {
                if (const ConnectionSlot* slot = profile->slot(ref)) {
                    slotLabels.append(slot->label.has_value()
                                          ? slot->label->display(lang)
                                          : slot->ref);
                    continue;
                }
            }
            slotLabels.append(ref);
        }
        m_homeConnTable->setItem(row, 0, readOnlyItem(connection.name));
        m_homeConnTable->setItem(row, 1, readOnlyItem(connectionTypeDisplay(connection.type)));
        m_homeConnTable->setItem(row, 2,
                                 readOnlyItem(connection.enabled ? I18n::t("Yes", "Да")
                                                                 : I18n::t("No", "Нет")));
        m_homeConnTable->setItem(row, 3, readOnlyItem(m_latencies.value(connection.id, QStringLiteral("—"))));
        m_homeConnTable->setItem(row, 4,
                                 readOnlyItem(slotLabels.isEmpty() ? QStringLiteral("—")
                                                                   : slotLabels.join(QStringLiteral(", "))));
    }
    m_homeConnTable->resizeColumnsToContents();
    m_homeConnTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);

    QStringList notices;
    if (m_lists.demo) {
        notices.append(I18n::t(
            "Service lists in this build are demo subsets. Rebuild lists.materialized.json for full coverage.",
            "Готовые списки в этой сборке — демонстрационные подмножества. Для полного состава "
            "пересоберите lists.materialized.json."));
    }
#ifndef Q_OS_ANDROID
    if (!QFileInfo::exists(resolvedCorePath())) {
        notices.append(I18n::t("sing-box core was not found: %1. Set the core path in Settings.",
                               "Ядро sing-box не найдено: %1. Укажите путь в Настройках.")
                           .arg(resolvedCorePath()));
    }
#endif
#ifdef Q_OS_MAC
    notices.append(I18n::t(
        "macOS preview build: enabling routing asks for your macOS password to start only the "
        "sing-box core; the application is not restarted.",
        "Предварительная сборка для macOS: при включении маршрутизации запрашивается пароль macOS "
        "только для запуска ядра sing-box; само приложение не перезапускается."));
#else
    notices.append(I18n::t(
        "Preview build: the privileged service and WFP fail-closed guard are not installed; the core "
        "runs as a normal user process.",
        "Предварительная сборка: привилегированная служба и WFP fail-closed guard не установлены; "
        "ядро запускается обычным процессом."));
#endif
    m_homeNoticeLabel->setText(notices.join(QLatin1Char('\n')));
}

// ---------------------------------------------------------------------------
// Rules page
// ---------------------------------------------------------------------------

QWidget* MainWindow::buildRulesPage()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(24, 20, 24, 20);
    layout->setSpacing(10);

    auto* title = new QLabel(I18n::t("Rules", "Правила"), page);
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 600;"));
    layout->addWidget(title);

    auto* profileRow = new QHBoxLayout;
    profileRow->addWidget(new QLabel(I18n::t("Profile:", "Профиль:"), page));
    m_rulesProfileCombo = new QComboBox(page);
    m_rulesProfileCombo->setMinimumWidth(260);
    connect(m_rulesProfileCombo, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this](int index) {
                if (m_updatingUi || index < 0)
                    return;
                onActiveProfileChanged(m_rulesProfileCombo->itemData(index).toString());
            });
    profileRow->addWidget(m_rulesProfileCombo, 1);
    auto* newProfileButton = new QPushButton(I18n::t("New profile", "Новый профиль"), page);
    connect(newProfileButton, &QPushButton::clicked, this, &MainWindow::addProfile);
    profileRow->addWidget(newProfileButton);
    m_deleteProfileButton = new QPushButton(I18n::t("Delete profile", "Удалить профиль"), page);
    connect(m_deleteProfileButton, &QPushButton::clicked, this, &MainWindow::deleteActiveProfile);
    profileRow->addWidget(m_deleteProfileButton);
    layout->addLayout(profileRow);

    auto* buttonRow = new QHBoxLayout;
    auto* addButton = new QPushButton(I18n::t("Add rule", "Добавить правило"), page);
    connect(addButton, &QPushButton::clicked, this, &MainWindow::addRule);
    m_editRuleButton = new QPushButton(I18n::t("Edit", "Изменить"), page);
    connect(m_editRuleButton, &QPushButton::clicked, this, &MainWindow::editSelectedRule);
    m_deleteRuleButton = new QPushButton(I18n::t("Delete", "Удалить"), page);
    connect(m_deleteRuleButton, &QPushButton::clicked, this, &MainWindow::deleteSelectedRule);
    auto* importButton = new QPushButton(I18n::t("Import rules...", "Импорт правил..."), page);
    connect(importButton, &QPushButton::clicked, this, &MainWindow::importRules);
    auto* exportButton = new QPushButton(I18n::t("Export rules...", "Экспорт правил..."), page);
    connect(exportButton, &QPushButton::clicked, this, &MainWindow::exportRules);
    m_resolveConflictsButton =
        new QPushButton(I18n::t("Remove overlaps", "Убрать пересечения"), page);
    connect(m_resolveConflictsButton, &QPushButton::clicked, this, &MainWindow::resolveConflicts);
    buttonRow->addWidget(addButton);
    buttonRow->addWidget(m_editRuleButton);
    buttonRow->addWidget(m_deleteRuleButton);
    buttonRow->addWidget(m_resolveConflictsButton);
    buttonRow->addStretch(1);
    buttonRow->addWidget(importButton);
    buttonRow->addWidget(exportButton);
    layout->addLayout(buttonRow);

    m_rulesTable = new QTableWidget(0, 5, page);
    m_rulesTable->setHorizontalHeaderLabels(
        {I18n::t("On", "Вкл"), I18n::t("Name", "Название"), I18n::t("Addresses", "Адреса"),
         I18n::t("Action", "Действие"), I18n::t("Conflicts", "Конфликты")});
    m_rulesTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_rulesTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_rulesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_rulesTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_rulesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_rulesTable->verticalHeader()->setVisible(false);
    m_rulesTable->setAlternatingRowColors(true);
    connect(m_rulesTable, &QTableWidget::itemChanged, this, &MainWindow::onRuleItemChanged);
    connect(m_rulesTable, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        editSelectedRule();
    });
    connect(m_rulesTable, &QTableWidget::itemSelectionChanged, this, [this]() {
        if (!m_rulesTable)
            return;
        const bool hasSelection = m_rulesTable->currentRow() >= 0;
        if (m_editRuleButton)
            m_editRuleButton->setEnabled(hasSelection);
        if (m_deleteRuleButton)
            m_deleteRuleButton->setEnabled(hasSelection);
    });
    layout->addWidget(m_rulesTable, 3);

    auto* conflictsLabel = new QLabel(
        I18n::t("Rule conflicts (overlaps are highlighted; at equal specificity the higher rule wins):",
                "Конфликты правил (пересечения подсвечиваются; при равной специфичности выигрывает "
                "правило выше):"),
        page);
    conflictsLabel->setWordWrap(true);
    layout->addWidget(conflictsLabel);
    m_conflictsList = new QListWidget(page);
    m_conflictsList->setMaximumHeight(105);
    layout->addWidget(m_conflictsList);

    auto* checkGroup = new QGroupBox(I18n::t("Check address", "Проверить адрес"), page);
    auto* checkLayout = new QVBoxLayout(checkGroup);
    auto* checkRow = new QHBoxLayout;
    m_checkInput = new QLineEdit(checkGroup);
    m_checkInput->setPlaceholderText(
        I18n::t("https://sub.example.com/path or 203.0.113.5", "https://sub.example.com/path или 203.0.113.5"));
    m_checkIp = new QLineEdit(checkGroup);
    m_checkIp->setPlaceholderText(I18n::t("Resolved IP (optional)", "IP после DNS (необязательно)"));
    m_checkIp->setMaximumWidth(230);
    auto* checkButton = new QPushButton(I18n::t("Check", "Проверить"), checkGroup);
    connect(checkButton, &QPushButton::clicked, this, &MainWindow::runAddressCheck);
    connect(m_checkInput, &QLineEdit::returnPressed, this, &MainWindow::runAddressCheck);
    checkRow->addWidget(m_checkInput, 2);
    checkRow->addWidget(m_checkIp, 1);
    checkRow->addWidget(checkButton);
    checkLayout->addLayout(checkRow);
    m_checkResult = new QLabel(checkGroup);
    m_checkResult->setWordWrap(true);
    m_checkResult->setTextFormat(Qt::RichText);
    m_checkResult->setTextInteractionFlags(Qt::TextSelectableByMouse);
    checkLayout->addWidget(m_checkResult);
    layout->addWidget(checkGroup);

    return page;
}

void MainWindow::refreshRules()
{
    if (!m_rulesTable || !m_rulesProfileCombo)
        return;
    AppState& state = m_store.state();
    const QString lang = I18n::language();

    m_updatingUi = true;
    m_rulesProfileCombo->clear();
    for (const RoutingProfile& profile : state.profiles)
        m_rulesProfileCombo->addItem(profile.name.display(lang), profile.id);
    const int profileIndex = m_rulesProfileCombo->findData(state.activeProfileId);
    if (profileIndex >= 0)
        m_rulesProfileCombo->setCurrentIndex(profileIndex);
    m_updatingUi = false;

    if (m_deleteProfileButton)
        m_deleteProfileButton->setEnabled(state.profiles.size() > 1);

    const RoutingProfile* profile = state.activeProfile();
    if (!profile) {
        m_rulesTable->setRowCount(0);
        return;
    }

    const QList<Conflict> conflicts = findConflicts(*profile, m_lists.patterns);
    QHash<QString, int> conflictCounts;
    for (const Conflict& conflict : conflicts) {
        ++conflictCounts[conflict.ruleAId];
        ++conflictCounts[conflict.ruleBId];
    }

    m_updatingUi = true;
    m_rulesTable->setRowCount(profile->rules.size());
    for (int row = 0; row < profile->rules.size(); ++row) {
        const Rule& rule = profile->rules.at(row);
        auto* enabledItem = new QTableWidgetItem;
        enabledItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        enabledItem->setCheckState(rule.enabled ? Qt::Checked : Qt::Unchecked);
        m_rulesTable->setItem(row, 0, enabledItem);

        auto* nameItem = readOnlyItem(rule.name.display(lang));
        nameItem->setData(Qt::UserRole, rule.id);
        if (!rule.enabled)
            nameItem->setForeground(QColor(QStringLiteral("#9ca3af")));
        m_rulesTable->setItem(row, 1, nameItem);

        Addresses displayAddresses = rule.addresses;
        for (QString& listId : displayAddresses.readyLists) {
            if (const ListInfo* info = m_catalog.find(listId))
                listId = info->names.display(lang);
        }
        auto* addressesItem = readOnlyItem(formatAddressesSummary(displayAddresses, 3));
        addressesItem->setToolTip(QStringLiteral("domains: %1\nlists: %2\nip: %3")
                                      .arg(rule.addresses.domains.join(QStringLiteral(", ")),
                                           rule.addresses.readyLists.join(QStringLiteral(", ")),
                                           rule.addresses.ipCidrs.join(QStringLiteral(", "))));
        m_rulesTable->setItem(row, 2, addressesItem);
        QString actionText = formatTarget(rule.target, profile, lang);
        QString actionTip;
        if (rule.target.kind == TargetKind::Connection) {
            const QString boundId = state.boundConnectionId(profile->id, rule.target.connectionRef);
            if (boundId.isEmpty()) {
                actionText += I18n::t(" (not bound)", " (не привязано)");
                actionTip = I18n::t("The slot is not bound to a connection: matching traffic is blocked.",
                                    "Слот не привязан к подключению: трафик по правилу блокируется.");
            } else if (const Connection* bound = state.connection(boundId)) {
                if (!bound->enabled)
                    actionTip = I18n::t("The bound connection is disabled: matching traffic is blocked.",
                                        "Привязанное подключение выключено: трафик по правилу блокируется.");
            }
        }
        auto* actionItem = readOnlyItem(actionText);
        if (!actionTip.isEmpty())
            actionItem->setToolTip(actionTip);
        m_rulesTable->setItem(row, 3, actionItem);

        const int count = conflictCounts.value(rule.id, 0);
        auto* conflictItem = readOnlyItem(count > 0 ? QString::number(count) : QString());
        if (count > 0) {
            conflictItem->setBackground(QColor(QStringLiteral("#fee2e2")));
            conflictItem->setForeground(QColor(QStringLiteral("#b91c1c")));
            conflictItem->setToolTip(I18n::t("This rule overlaps with %1 other rule(s).",
                                             "Правило пересекается с %1 другим(и) правилом(ами).")
                                         .arg(count));
        }
        m_rulesTable->setItem(row, 4, conflictItem);
    }
    m_updatingUi = false;
    m_rulesTable->resizeColumnsToContents();
    m_rulesTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);

    const bool hasSelection = m_rulesTable->currentRow() >= 0;
    if (m_editRuleButton)
        m_editRuleButton->setEnabled(hasSelection);
    if (m_deleteRuleButton)
        m_deleteRuleButton->setEnabled(hasSelection);

    refreshConflicts();
    if (m_resolveConflictsButton)
        m_resolveConflictsButton->setEnabled(!m_conflictsList || m_conflictsList->count() > 0);
}

void MainWindow::refreshConflicts()
{
    if (!m_conflictsList)
        return;
    m_conflictsList->clear();
    const RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const QString lang = I18n::language();
    auto nameOf = [profile, lang](const QString& ruleId) {
        for (const Rule& rule : profile->rules) {
            if (rule.id == ruleId)
                return rule.name.display(lang);
        }
        return ruleId;
    };
    const QList<Conflict> conflicts = findConflicts(*profile, m_lists.patterns);
    if (conflicts.isEmpty()) {
        auto* item = new QListWidgetItem(I18n::t("No conflicts between enabled rules.",
                                                 "Конфликтов между включёнными правилами нет."),
                                         m_conflictsList);
        item->setFlags(item->flags() & ~Qt::ItemIsSelectable);
        return;
    }
    for (const Conflict& conflict : conflicts) {
        QStringList examples;
        for (int i = 0; i < conflict.examples.size() && i < 3; ++i) {
            const ConflictExample& example = conflict.examples.at(i);
            examples.append(QStringLiteral("%1 → %2").arg(example.address,
                                                          nameOf(example.winnerRuleId)));
        }
        const QString kind = conflict.kind == QStringLiteral("ip") ? I18n::t("IP", "IP")
                                                                   : I18n::t("domains", "домены");
        const QString line = I18n::t("%1 ↔ %2 — %3, overlaps: %4; examples: %5",
                                     "%1 ↔ %2 — %3, пересечений: %4; примеры: %5")
                                 .arg(nameOf(conflict.ruleAId), nameOf(conflict.ruleBId), kind,
                                      QString::number(conflict.overlapCount), examples.join(QStringLiteral("; ")));
        auto* item = new QListWidgetItem(line, m_conflictsList);
        item->setForeground(QColor(QStringLiteral("#b91c1c")));
        item->setToolTip(line);
    }
}

void MainWindow::addRule()
{
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    Rule rule;
    rule.id = QStringLiteral("r-") + shortUuid();
    while (std::any_of(profile->rules.cbegin(), profile->rules.cend(),
                       [&rule](const Rule& existing) { return existing.id == rule.id; }))
        rule.id = QStringLiteral("r-") + shortUuid();
    rule.enabled = true;
    rule.target = Target::direct();

    RuleDialog dialog(rule, *profile, m_catalog, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    profile->rules.append(dialog.result());
    persist();
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::editSelectedRule()
{
    if (!m_rulesTable || m_rulesTable->currentRow() < 0)
        return;
    const int row = m_rulesTable->currentRow();
    QTableWidgetItem* idItem = m_rulesTable->item(row, 1);
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!idItem || !profile)
        return;
    const QString ruleId = idItem->data(Qt::UserRole).toString();
    int index = -1;
    for (int i = 0; i < profile->rules.size(); ++i) {
        if (profile->rules.at(i).id == ruleId) {
            index = i;
            break;
        }
    }
    if (index < 0)
        return;
    RuleDialog dialog(profile->rules.at(index), *profile, m_catalog, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    profile->rules[index] = dialog.result();
    persist();
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::deleteSelectedRule()
{
    if (!m_rulesTable || m_rulesTable->currentRow() < 0)
        return;
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const int row = m_rulesTable->currentRow();
    QTableWidgetItem* idItem = m_rulesTable->item(row, 1);
    if (!idItem)
        return;
    const QString ruleId = idItem->data(Qt::UserRole).toString();
    const QString name = idItem->text();
    if (!confirmAction(this, I18n::t("Delete rule", "Удалить правило"),
                       I18n::t("Delete rule \"%1\"?", "Удалить правило «%1»?").arg(name),
                       I18n::t("Delete", "Удалить")))
        return;
    for (int i = 0; i < profile->rules.size(); ++i) {
        if (profile->rules.at(i).id == ruleId) {
            profile->rules.removeAt(i);
            break;
        }
    }
    persist();
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::resolveConflicts()
{
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const int removed = resolveRuleConflicts(*profile, m_lists.patterns);
    if (removed <= 0)
        return;
    persist();
    refreshAll();
    restartCoreIfRunning();
    statusBar()->showMessage(
        I18n::t("Removed %1 overlapping address entries from lower rules.",
                "Удалено пересекающихся адресов из нижних правил: %1").arg(removed),
        5000);
}

void MainWindow::showSelfDiagnostics()
{
    const SelfDiagnosticsReport report = collectSelfDiagnostics(
        m_paths,
        m_core->state() == CoreProcess::State::Running ? QStringLiteral("Running")
            : m_core->state() == CoreProcess::State::Error ? QStringLiteral("Error")
            : m_core->state() == CoreProcess::State::Starting ? QStringLiteral("Starting")
            : QStringLiteral("Stopped"),
        m_core->stateDetail(), m_coreStarts, m_lastApplyMs, m_maxEventLoopLagMs);
    Logger::instance().info(QStringLiteral("self-diagnostics requested:\n%1").arg(report.text));

    QMessageBox box(this);
    box.setWindowTitle(I18n::t("Self-diagnostics", "Самодиагностика"));
    box.setIcon(report.healthy ? QMessageBox::Information : QMessageBox::Warning);
    box.setText(I18n::t("Application health check", "Проверка состояния приложения"));
    box.setDetailedText(report.text);
    auto* repair = box.addButton(I18n::t("Repair", "Восстановить"), QMessageBox::ActionRole);
    box.addButton(QMessageBox::Close);
    box.exec();
    if (box.clickedButton() == repair)
        repairRuntime();
}

void MainWindow::repairRuntime()
{
    Logger::instance().warn(QStringLiteral("self-diagnostics repair requested"));
    if (m_core->isActive())
        m_core->stop();
    cleanupStaleTun(QStringLiteral("vpnopenwrt"), true);
    clearTunDnsOverride(QStringLiteral("vpnopenwrt"));
    RoutingProfile* profile = m_store.state().activeProfile();
    int removed = 0;
    if (profile)
        removed = resolveRuleConflicts(*profile, m_lists.patterns);
    persist();
    refreshAll();
    statusBar()->showMessage(
        I18n::t("Repair complete: stale TUN cleaned, %1 overlaps removed.",
                "Восстановление завершено: TUN очищен, пересечений убрано: %1").arg(removed),
        6000);
    if (m_store.state().settings.routingEnabled && !m_core->isActive())
        startRouting();
}

void MainWindow::resetKeysAndSubscriptions()
{
    const auto answer = QMessageBox::question(
        this,
        I18n::t("Reset keys & subscriptions", "Сбросить ключи и подписки"),
        I18n::t("Delete all saved VPN keys/secrets, subscriptions, connections and slot bindings? "
                "Rules, chosen sites and interface settings will be kept. You can then add a "
                "subscription again to refresh the bound access key.",
                "Удалить все сохранённые ключи/секреты VPN, подписки, подключения и привязки "
                "слотов? Правила, выбранные сайты и настройки интерфейса сохранятся. После этого "
                "можно заново добавить подписку, чтобы обновить привязанный ключ доступа."),
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
    if (answer != QMessageBox::Yes)
        return;

    Logger::instance().warn(QStringLiteral("reset keys and subscriptions requested by user"));
    if (m_store.state().settings.routingEnabled)
        stopRouting();
    else
        m_core->stop();

    AppState& state = m_store.state();
    state.subscriptions.clear();
    state.connections.clear();
    state.bindings.clear();
    m_slotConnection.clear();
    m_selectorDefaults.clear();
    m_store.state().settings.routingEnabled = false;
    QString error;
    if (!m_store.clearSecrets(&error)) {
        QMessageBox::warning(this, I18n::t("Reset failed", "Не удалось сбросить"),
                             error);
        return;
    }
    persist();
    refreshAll();
    statusBar()->showMessage(
        I18n::t("Keys, subscriptions and connections removed. Add a subscription to refresh.",
                "Ключи, подписки и подключения удалены. Добавьте подписку для обновления."),
        8000);
}

void MainWindow::onRuleItemChanged(QTableWidgetItem* item)
{
    if (m_updatingUi || !item || item->column() != 0)
        return;
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile || item->row() < 0 || item->row() >= profile->rules.size())
        return;
    Rule& rule = profile->rules[item->row()];
    const bool enabled = item->checkState() == Qt::Checked;
    if (rule.enabled == enabled)
        return;
    rule.enabled = enabled;
    Logger::instance().info(QStringLiteral("rule %1 %2").arg(rule.id, enabled ? QStringLiteral("enabled")
                                                                              : QStringLiteral("disabled")));
    persist();
    QTimer::singleShot(0, this, [this]() {
        refreshRules();
        refreshHome();
    });
    restartCoreIfRunning();
}

void MainWindow::addProfile()
{
    bool ok = false;
    const QString name = QInputDialog::getText(this, I18n::t("New profile", "Новый профиль"),
                                               I18n::t("Profile name:", "Название профиля:"),
                                               QLineEdit::Normal, QString(), &ok)
                             .trimmed();
    if (!ok || name.isEmpty())
        return;
    AppState& state = m_store.state();
    QString slug = ConnectionImporter::slugify(name, 24);
    if (slug.isEmpty())
        slug = QStringLiteral("profile");
    QString id = slug + QStringLiteral("-") + QUuid::createUuid().toString(QUuid::WithoutBraces).left(6);
    while (state.profile(id))
        id = slug + QStringLiteral("-") + QUuid::createUuid().toString(QUuid::WithoutBraces).left(6);

    RoutingProfile profile;
    profile.id = id;
    profile.name = {name, name};
    profile.enabled = true;
    profile.defaultTarget = Target::direct();
    state.profiles.append(profile);
    state.activeProfileId = id;
    state.settings.activeProfileId = id;
    persist();
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::deleteActiveProfile()
{
    AppState& state = m_store.state();
    if (state.profiles.size() <= 1) {
        QMessageBox::information(this, I18n::t("Delete profile", "Удалить профиль"),
                                 I18n::t("At least one profile must remain.",
                                         "Должен остаться хотя бы один профиль."));
        return;
    }
    const RoutingProfile* profile = state.activeProfile();
    if (!profile)
        return;
    const QString name = profile->name.display(I18n::language());
    if (!confirmAction(this, I18n::t("Delete profile", "Удалить профиль"),
                       I18n::t("Delete profile \"%1\" and its bindings?",
                               "Удалить профиль «%1» и его привязки?").arg(name),
                       I18n::t("Delete", "Удалить")))
        return;
    const QString id = profile->id;
    for (int i = 0; i < state.profiles.size(); ++i) {
        if (state.profiles.at(i).id == id) {
            state.profiles.removeAt(i);
            break;
        }
    }
    state.bindings.remove(id);
    state.activeProfileId = state.profiles.first().id;
    state.settings.activeProfileId = state.activeProfileId;
    persist();
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::importRules()
{
    const QString path = QFileDialog::getOpenFileName(
        this, I18n::t("Import rules", "Импорт правил"), QDir::homePath(),
        I18n::t("Rules export (*.json);;All files (*)", "Экспорт правил (*.json);;Все файлы (*)"));
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, I18n::t("Import rules", "Импорт правил"),
                             I18n::t("Cannot read %1: %2", "Не удалось прочитать %1: %2")
                                 .arg(path, file.errorString()));
        return;
    }
    QJsonParseError parseError {};
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        QMessageBox::warning(this, I18n::t("Import rules", "Импорт правил"),
                             I18n::t("Invalid JSON: %1", "Неверный JSON: %1")
                                 .arg(parseError.errorString()));
        return;
    }
    try {
        RoutingProfile profile = importRulesExport(document.object(), m_catalog.ids());
        AppState& state = m_store.state();
        while (state.profile(profile.id))
            profile.id = profile.id + QStringLiteral("-") + shortUuid().left(4);
        state.profiles.append(profile);
        state.activeProfileId = profile.id;
        state.settings.activeProfileId = profile.id;
        persist();
        Logger::instance().info(
            QStringLiteral("rules imported from %1 into profile %2").arg(path, profile.id));
        refreshAll();
        restartCoreIfRunning();
    } catch (const RuleModelError& exception) {
        QMessageBox::warning(this, I18n::t("Import rules", "Импорт правил"), exception.message());
    }
}

void MainWindow::exportRules()
{
    const RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const QString suggested =
        QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation))
            .filePath(profile->id + QStringLiteral(".rules.json"));
    const QString path = QFileDialog::getSaveFileName(
        this, I18n::t("Export rules", "Экспорт правил"), suggested,
        I18n::t("Rules export (*.json)", "Экспорт правил (*.json)"));
    if (path.isEmpty())
        return;
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        QMessageBox::warning(this, I18n::t("Export rules", "Экспорт правил"),
                             I18n::t("Cannot write %1: %2", "Не удалось записать %1: %2")
                                 .arg(path, file.errorString()));
        return;
    }
    const QJsonObject exportObject = makeRulesExport(*profile, QStringLiteral("1.0.0"));
    file.write(QJsonDocument(exportObject).toJson(QJsonDocument::Indented));
    if (!file.commit()) {
        QMessageBox::warning(this, I18n::t("Export rules", "Экспорт правил"),
                             I18n::t("Cannot save %1", "Не удалось сохранить %1").arg(path));
        return;
    }
    Logger::instance().info(QStringLiteral("rules exported to %1 (no secrets)").arg(path));
    QMessageBox::information(
        this, I18n::t("Export rules", "Экспорт правил"),
        I18n::t("Rules exported without keys or passwords:\n%1", "Правила экспортированы без ключей и паролей:\n%1")
            .arg(QDir::toNativeSeparators(path)));
}

void MainWindow::runAddressCheck()
{
    if (!m_checkInput || !m_checkResult)
        return;
    const QString input = m_checkInput->text().trimmed();
    if (input.isEmpty())
        return;
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const QString lang = I18n::language();
    auto escaped = [](const QString& text) { return text.toHtmlEscaped(); };
    try {
        const CheckResult result =
            checkAddress(*profile, input, m_lists.patterns, m_checkIp->text().trimmed());
        QString ruleName = I18n::t("no rule (fallback)", "правило не найдено (по умолчанию)");
        if (!result.ruleId.isEmpty()) {
            for (const Rule& rule : profile->rules) {
                if (rule.id == result.ruleId) {
                    ruleName = QStringLiteral("%1 (%2)").arg(rule.name.display(lang), rule.id);
                    break;
                }
            }
        }
        const QString stage = result.stage == QStringLiteral("domain")
            ? I18n::t("by domain", "по домену")
            : result.stage == QStringLiteral("ip") ? I18n::t("by resolved IP", "по IP после DNS")
                                                  : I18n::t("fallback", "по умолчанию");
        const QString target =
            escaped(formatTarget(result.target, profile, lang));
        m_checkResult->setText(
            QStringLiteral("<b>%1</b>: %2<br>%3: %4 → %5<br><span style='color:#6b7280'>%6</span>")
                .arg(escaped(result.normalized), escaped(stage), I18n::t("Rule", "Правило"),
                     escaped(ruleName), target, escaped(result.reason)));
    } catch (const RuleModelError& exception) {
        m_checkResult->setText(QStringLiteral("<span style='color:#dc2626'>%1</span>")
                                   .arg(escaped(exception.message())));
    }
}

// ---------------------------------------------------------------------------
// Connections page
// ---------------------------------------------------------------------------

QWidget* MainWindow::buildConnectionsPage()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(24, 20, 24, 20);
    layout->setSpacing(10);

    auto* title = new QLabel(I18n::t("Connections", "Подключения"), page);
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 600;"));
    layout->addWidget(title);

    auto* addAllButton = new QPushButton(
        I18n::t("Add all servers for me (from subscriptions)", "Добавить все серверы за меня (из подписок)"), page);
    addAllButton->setMinimumHeight(38);
    addAllButton->setCursor(Qt::PointingHandCursor);
    addAllButton->setStyleSheet(QStringLiteral(
        "QPushButton { background: #2563eb; color: white; font-size: 14px; font-weight: 600; "
        "border: none; border-radius: 6px; padding: 8px 14px; } "
        "QPushButton:hover { background: #1d4ed8; }"));
    connect(addAllButton, &QPushButton::clicked, this, &MainWindow::addAllServers);
    layout->addWidget(addAllButton);

    m_connTable = new QTableWidget(0, 6, page);
    m_connTable->setHorizontalHeaderLabels(
        {I18n::t("Name", "Название"), I18n::t("Type", "Тип"), I18n::t("Enabled", "Включено"),
         I18n::t("Endpoint", "Сервер"), I18n::t("Latency", "Задержка"),
         I18n::t("Status", "Состояние")});
    m_connTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_connTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_connTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_connTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_connTable->verticalHeader()->setVisible(false);
    m_connTable->setAlternatingRowColors(true);
    connect(m_connTable, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        editSelectedConnection();
    });
    layout->addWidget(m_connTable, 2);

    auto* buttonGrid = new QGridLayout;
    auto* importFilesButton = new QPushButton(I18n::t("Import files...", "Импорт файлов..."), page);
    connect(importFilesButton, &QPushButton::clicked, this, &MainWindow::importFromFiles);
    auto* importTextButton = new QPushButton(I18n::t("Paste / import text...", "Вставить / импорт текста..."), page);
    connect(importTextButton, &QPushButton::clicked, this, &MainWindow::importFromText);
    auto* importSubButton = new QPushButton(I18n::t("Import subscription...", "Импорт подписки..."), page);
    connect(importSubButton, &QPushButton::clicked, this, &MainWindow::importSubscription);
    auto* addButton = new QPushButton(I18n::t("Add manually...", "Добавить вручную..."), page);
    connect(addButton, &QPushButton::clicked, this, &MainWindow::addConnection);
    m_editConnButton = new QPushButton(I18n::t("Edit", "Изменить"), page);
    connect(m_editConnButton, &QPushButton::clicked, this, &MainWindow::editSelectedConnection);
    m_deleteConnButton = new QPushButton(I18n::t("Delete", "Удалить"), page);
    connect(m_deleteConnButton, &QPushButton::clicked, this, &MainWindow::deleteSelectedConnection);
    m_toggleConnButton = new QPushButton(I18n::t("Enable / disable", "Включить / выключить"), page);
    connect(m_toggleConnButton, &QPushButton::clicked, this, &MainWindow::onToggleConnection);
    auto* probeButton = new QPushButton(I18n::t("Check ping (all)", "Проверить пинг всех"), page);
    connect(probeButton, &QPushButton::clicked, this, &MainWindow::probeLatencies);
    m_updateServersButton =
        new QPushButton(I18n::t("Update servers", "Обновить серверы"), page);
    connect(m_updateServersButton, &QPushButton::clicked, this, &MainWindow::addAllServers);
    buttonGrid->addWidget(importFilesButton, 0, 0);
    buttonGrid->addWidget(importTextButton, 0, 1);
    buttonGrid->addWidget(importSubButton, 0, 2);
    buttonGrid->addWidget(addButton, 0, 3);
    buttonGrid->addWidget(m_editConnButton, 1, 0);
    buttonGrid->addWidget(m_deleteConnButton, 1, 1);
    buttonGrid->addWidget(m_toggleConnButton, 1, 2);
    buttonGrid->addWidget(probeButton, 1, 3);
    buttonGrid->addWidget(m_updateServersButton, 2, 0);
    layout->addLayout(buttonGrid);

    connect(m_connTable, &QTableWidget::itemSelectionChanged, this, [this]() {
        if (!m_connTable)
            return;
        const bool hasSelection = m_connTable->currentRow() >= 0;
        if (m_editConnButton)
            m_editConnButton->setEnabled(hasSelection);
        if (m_deleteConnButton)
            m_deleteConnButton->setEnabled(hasSelection);
        if (m_toggleConnButton)
            m_toggleConnButton->setEnabled(hasSelection);
    });

    auto* bindingsGroup =
        new QGroupBox(I18n::t("Slot bindings of the active profile", "Привязки слотов активного профиля"), page);
    auto* bindingsLayout = new QVBoxLayout(bindingsGroup);
    auto* bindingsHint = new QLabel(
        I18n::t("Rules route traffic to a slot; each slot is bound to one connection. "
                "Enabling or disabling a connection switches its slot between the connection and block.",
                "Правила направляют трафик в слот; слот привязан к одному подключению. "
                "Включение и отключение подключения переключает его слот между подключением и блокировкой."),
        bindingsGroup);
    bindingsHint->setWordWrap(true);
    bindingsLayout->addWidget(bindingsHint);

    m_slotsTable = new QTableWidget(0, 2, bindingsGroup);
    m_slotsTable->setHorizontalHeaderLabels({I18n::t("Slot", "Слот"), I18n::t("Connection", "Подключение")});
    m_slotsTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_slotsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_slotsTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_slotsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_slotsTable->verticalHeader()->setVisible(false);
    m_slotsTable->setMaximumHeight(150);
    bindingsLayout->addWidget(m_slotsTable);

    auto* slotButtons = new QHBoxLayout;
    auto* addSlotButton = new QPushButton(I18n::t("Add slot...", "Добавить слот..."), bindingsGroup);
    connect(addSlotButton, &QPushButton::clicked, this, &MainWindow::addSlot);
    m_deleteSlotButton = new QPushButton(I18n::t("Delete slot", "Удалить слот"), bindingsGroup);
    connect(m_deleteSlotButton, &QPushButton::clicked, this, &MainWindow::deleteSelectedSlot);
    slotButtons->addWidget(addSlotButton);
    slotButtons->addWidget(m_deleteSlotButton);
    slotButtons->addStretch(1);
    bindingsLayout->addLayout(slotButtons);
    layout->addWidget(bindingsGroup, 1);

    return page;
}

void MainWindow::refreshConnectionsTable()
{
    if (!m_connTable)
        return;
    AppState& state = m_store.state();
    const RoutingProfile* profile = state.activeProfile();
    QHash<QString, QStringList> slotsByConnection;
    if (profile) {
        const auto profileBindings = state.bindings.value(profile->id);
        for (auto it = profileBindings.begin(); it != profileBindings.end(); ++it)
            slotsByConnection[it.value()].append(it.key());
    }

    m_connTable->setRowCount(state.connections.size());
    for (int row = 0; row < state.connections.size(); ++row) {
        const Connection& connection = state.connections.at(row);
        QStringList slotNames = slotsByConnection.value(connection.id);
        std::sort(slotNames.begin(), slotNames.end());
        m_connTable->setItem(row, 0, readOnlyItem(connection.name));
        m_connTable->setItem(row, 1, readOnlyItem(connectionTypeDisplay(connection.type)));
        m_connTable->setItem(row, 2,
                             readOnlyItem(connection.enabled ? I18n::t("Yes", "Да")
                                                             : I18n::t("No", "Нет")));
        m_connTable->setItem(row, 3, readOnlyItem(connection.endpointSummary()));
        m_connTable->setItem(row, 4, readOnlyItem(m_latencies.value(connection.id, QStringLiteral("—"))));
        QString status = slotNames.isEmpty()
            ? I18n::t("not bound", "не привязано")
            : I18n::t("slot: %1", "слот: %1").arg(slotNames.join(QStringLiteral(", ")));
        if (!connection.warnings.isEmpty())
            status += QStringLiteral(" · ⚠");
        auto* statusItem = readOnlyItem(status);
        if (!connection.warnings.isEmpty())
            statusItem->setToolTip(connection.warnings.join(QLatin1Char('\n')));
        m_connTable->setItem(row, 5, statusItem);
    }
    if (!m_connTable->isColumnHidden(0))
        m_connTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    const bool hasSelection = m_connTable->currentRow() >= 0;
    if (m_editConnButton)
        m_editConnButton->setEnabled(hasSelection);
    if (m_deleteConnButton)
        m_deleteConnButton->setEnabled(hasSelection);
    if (m_toggleConnButton)
        m_toggleConnButton->setEnabled(hasSelection);
    if (m_updateServersButton) {
        const int subs = m_store.state().subscriptions.size();
        m_updateServersButton->setText(
            I18n::t("Update servers (%1)", "Обновить серверы (подписок: %1)").arg(subs));
    }
}

void MainWindow::refreshBindings()
{
    if (!m_slotsTable)
        return;
    m_updatingUi = true;
    m_slotsTable->setRowCount(0);
    m_bindingCombos.clear();
    AppState& state = m_store.state();
    const RoutingProfile* profile = state.activeProfile();
    if (profile) {
        const QString lang = I18n::language();
        m_slotsTable->setRowCount(profile->connectionSlots.size());
        for (int row = 0; row < profile->connectionSlots.size(); ++row) {
            const ConnectionSlot& slot = profile->connectionSlots.at(row);
            QString label = slot.label.has_value() ? slot.label->display(lang) : slot.ref;
            if (label != slot.ref)
                label += QStringLiteral(" (%1)").arg(slot.ref);
            if (!slot.suggestedType.isEmpty())
                label += QStringLiteral(" · %1").arg(slot.suggestedType);
            auto* labelItem = readOnlyItem(label);
            labelItem->setData(Qt::UserRole, slot.ref);
            m_slotsTable->setItem(row, 0, labelItem);

            auto* combo = new QComboBox(m_slotsTable);
            combo->addItem(I18n::t("(not bound)", "(не привязано)"), QString());
            for (const Connection& connection : state.connections) {
                combo->addItem(QStringLiteral("%1 [%2]").arg(connection.name,
                                                             connectionTypeDisplay(connection.type)),
                               connection.id);
            }
            const QString current = state.boundConnectionId(profile->id, slot.ref);
            const int index = combo->findData(current);
            combo->setCurrentIndex(index >= 0 ? index : 0);
            const QString slotRef = slot.ref;
            connect(combo, qOverload<int>(&QComboBox::currentIndexChanged), this,
                    [this, slotRef, combo](int comboIndex) {
                        if (m_updatingUi || comboIndex < 0)
                            return;
                        onBindingChanged(slotRef, combo->itemData(comboIndex).toString());
                    });
            m_slotsTable->setCellWidget(row, 1, combo);
            m_bindingCombos.insert(slot.ref, combo);
        }
        if (m_deleteSlotButton)
            m_deleteSlotButton->setEnabled(!profile->connectionSlots.isEmpty());
    } else if (m_deleteSlotButton) {
        m_deleteSlotButton->setEnabled(false);
    }
    m_updatingUi = false;
}

void MainWindow::addSlot()
{
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    bool ok = false;
    const QString name = QInputDialog::getText(
                             this, I18n::t("New slot", "Новый слот"),
                             I18n::t("Slot name (Latin letters, digits, hyphen):",
                                     "Имя слота (латиница, цифры, дефис):"),
                             QLineEdit::Normal, QString(), &ok)
                             .trimmed();
    if (!ok || name.isEmpty())
        return;
    QString ref = ConnectionImporter::slugify(name, 28);
    if (ref.isEmpty()) {
        QMessageBox::warning(this, I18n::t("New slot", "Новый слот"),
                             I18n::t("The slot name must contain Latin letters or digits.",
                                     "Имя слота должно содержать латинские буквы или цифры."));
        return;
    }
    if (profile->slot(ref)) {
        QMessageBox::warning(this, I18n::t("New slot", "Новый слот"),
                             I18n::t("A slot with id \"%1\" already exists.", "Слот с id «%1» уже существует.")
                                 .arg(ref));
        return;
    }
    ConnectionSlot slot;
    slot.ref = ref;
    slot.label = LocalizedName{name, name};
    profile->connectionSlots.append(slot);
    persist();
    Logger::instance().info(QStringLiteral("slot %1 added to profile %2").arg(ref, profile->id));
    refreshBindings();
    refreshHome();
}

void MainWindow::deleteSelectedSlot()
{
    if (!m_slotsTable || m_slotsTable->currentRow() < 0)
        return;
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    const int row = m_slotsTable->currentRow();
    QTableWidgetItem* item = m_slotsTable->item(row, 0);
    if (!item)
        return;
    const QString ref = item->data(Qt::UserRole).toString();
    for (const Rule& rule : profile->rules) {
        if (rule.target.kind == TargetKind::Connection && rule.target.connectionRef == ref) {
            QMessageBox::warning(
                this, I18n::t("Delete slot", "Удалить слот"),
                I18n::t("Slot \"%1\" is used by rule \"%2\". Change or delete the rule first.",
                        "Слот «%1» используется правилом «%2». Сначала измените или удалите правило.")
                    .arg(ref, rule.name.display(I18n::language())));
            return;
        }
    }
    if (!confirmAction(this, I18n::t("Delete slot", "Удалить слот"),
                       I18n::t("Delete slot \"%1\" and its binding?",
                               "Удалить слот «%1» и его привязку?").arg(ref),
                       I18n::t("Delete", "Удалить")))
        return;
    for (int i = 0; i < profile->connectionSlots.size(); ++i) {
        if (profile->connectionSlots.at(i).ref == ref) {
            profile->connectionSlots.removeAt(i);
            break;
        }
    }
    m_store.state().bindings[profile->id].remove(ref);
    persist();
    refreshBindings();
    refreshHome();
}

void MainWindow::onBindingChanged(const QString& slotRef, const QString& connectionId)
{
    RoutingProfile* profile = m_store.state().activeProfile();
    if (!profile)
        return;
    m_store.state().bind(profile->id, slotRef, connectionId);
    persist();
    Logger::instance().info(
        QStringLiteral("slot %1 of profile %2 bound to %3")
            .arg(slotRef, profile->id, connectionId.isEmpty() ? QStringLiteral("<none>") : connectionId));
    refreshHome();
    restartCoreIfRunning();
}

void MainWindow::importFromFiles()
{
    const QStringList files = QFileDialog::getOpenFileNames(
        this, I18n::t("Import connection files", "Импорт файлов подключений"), QDir::homePath(),
        I18n::t("Connection profiles (*.conf *.ovpn *.txt *.json);;All files (*)",
                "Профили подключений (*.conf *.ovpn *.txt *.json);;Все файлы (*)"));
    if (files.isEmpty())
        return;
    QList<ImportedConnection> all;
    QStringList globalWarnings;
    for (const QString& path : files) {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            globalWarnings.append(I18n::t("Cannot read %1: %2", "Не удалось прочитать %1: %2")
                                      .arg(path, file.errorString()));
            continue;
        }
        const QString text = QString::fromUtf8(file.readAll());
        const QString baseName = QFileInfo(path).completeBaseName();
        try {
            const QList<ImportedConnection> imported =
                ConnectionImporter::importText(text, baseName, QString(), &globalWarnings);
            if (imported.isEmpty())
                globalWarnings.append(I18n::t("Nothing recognised in %1", "Не удалось распознать %1").arg(path));
            all.append(imported);
        } catch (const RuleModelError& exception) {
            globalWarnings.append(QStringLiteral("%1: %2").arg(QFileInfo(path).fileName(), exception.message()));
        }
    }
    if (!globalWarnings.isEmpty()) {
        for (const QString& warning : globalWarnings)
            Logger::instance().warn(QStringLiteral("import: %1").arg(warning));
    }
    if (all.isEmpty()) {
        QMessageBox::warning(this, I18n::t("Import", "Импорт"),
                             I18n::t("No connections were imported.\n%1", "Подключения не импортированы.\n%1")
                                 .arg(globalWarnings.join(QLatin1Char('\n'))));
        return;
    }
    for (const ImportedConnection& item : all)
        globalWarnings.append(item.warnings);
    if (addImportedConnections(all, QString()) && !globalWarnings.isEmpty()) {
        // addImportedConnections already showed its own warning summary for item warnings.
    }
}

void MainWindow::importFromText()
{
    TextImportDialog dialog(this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const QString text = dialog.text();
    if (text.trimmed().isEmpty())
        return;
    QStringList warnings;
    QList<ImportedConnection> imported;
    try {
        imported = ConnectionImporter::importText(text, dialog.name(), QString(), &warnings);
    } catch (const RuleModelError& exception) {
        QMessageBox::warning(this, I18n::t("Import", "Импорт"), exception.message());
        return;
    }
    for (const QString& warning : warnings)
        Logger::instance().warn(QStringLiteral("import: %1").arg(warning));
    if (imported.isEmpty()) {
        QMessageBox::warning(this, I18n::t("Import", "Импорт"),
                             I18n::t("No connections were recognised.", "Подключения не распознаны."));
        return;
    }
    for (const ImportedConnection& item : imported) {
        for (const QString& warning : item.warnings)
            Logger::instance().warn(QStringLiteral("import: %1").arg(warning));
    }
    addImportedConnections(imported, QString());
}

void MainWindow::importSubscription()
{
    bool ok = false;
    const QString url = QInputDialog::getText(
                            this, I18n::t("Import subscription", "Импорт подписки"),
                            I18n::t("Subscription URL (URI list, base64, sing-box/Xray JSON):",
                                    "URL подписки (список URI, base64, JSON sing-box/Xray):"),
                            QLineEdit::Normal, QString(), &ok)
                            .trimmed();
    if (!ok || url.isEmpty())
        return;
    const QUrl parsed(url);
    if (!isHttpUrl(parsed)) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"),
                             I18n::t("Only http:// and https:// URLs are supported.",
                                     "Поддерживаются только адреса http:// и https://."));
        return;
    }

    QString downloadError;
    const QString raw = downloadText(parsed, &downloadError);
    if (!downloadError.isEmpty()) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"), downloadError);
        return;
    }
    QString decodeError;
    const QString body = ConnectionImporter::decodeSubscription(raw, &decodeError);
    if (body.isEmpty()) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"), decodeError);
        return;
    }
    if (vpn::SubscriptionCompat::isProviderMessage(body)) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"),
                             subscriptionLimitMessage());
        return;
    }
    QStringList warnings;
    QList<ImportedConnection> imported;
    try {
        imported = ConnectionImporter::importText(body, parsed.host(), QString(), &warnings);
    } catch (const RuleModelError& exception) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"), exception.message());
        return;
    }
    if (imported.isEmpty()) {
        QMessageBox::warning(this, I18n::t("Import subscription", "Импорт подписки"),
                             I18n::t("The subscription contains no recognised connections.\n%1",
                                     "Подписка не содержит распознанных подключений.\n%1")
                                 .arg(warnings.join(QLatin1Char('\n'))));
        return;
    }
    for (const QString& warning : warnings)
        Logger::instance().warn(QStringLiteral("subscription: %1").arg(warning));
    Subscription subscription;
    subscription.id = ConnectionImporter::makeId(QStringLiteral("sub"), parsed.host());
    subscription.name = parsed.host();
    subscription.url = url;
    subscription.format = ConnectionImporter::formatName(ConnectionImporter::detectFormat(body));
    subscription.lastFetched = QDateTime::currentDateTimeUtc();
    subscription.importedCount = imported.size();
    m_store.state().subscriptions.append(subscription);
    Logger::instance().info(QStringLiteral("subscription fetched: %1 connections").arg(imported.size()));
    addImportedConnections(imported, subscription.id);
}

MainWindow::MergeResult MainWindow::mergeImportedConnections(
    const QList<ImportedConnection>& imported, const QString& subscriptionId)
{
    AppState& state = m_store.state();
    QSet<QByteArray> existing;
    for (const Connection& connection : state.connections)
        existing.insert(ConnectionImporter::fingerprint(connection, m_store.secretsFor(connection.id)));

    MergeResult result;
    for (const ImportedConnection& item : imported) {
        Connection connection = item.connection;
        if (connection.id.isEmpty())
            continue;
        const QJsonObject secrets = connection.secrets;
        const QByteArray fingerprint = ConnectionImporter::fingerprint(connection, secrets);
        const QStringList connectionWarnings =
            item.warnings.isEmpty() ? connection.warnings : item.warnings;
        for (const QString& warning : connectionWarnings)
            result.warnings.append(QStringLiteral("%1: %2").arg(connection.name, warning));
        if (existing.contains(fingerprint)) {
            ++result.skipped;
            continue;
        }
        while (state.connection(connection.id)) {
            connection.id =
                ConnectionImporter::makeId(connectionTypeId(connection.type), connection.name);
        }
        connection.enabled = true;
        if (!subscriptionId.isEmpty())
            connection.subscriptionId = subscriptionId;
        else
            connection.subscriptionId.clear();
        connection.secrets = {};
        state.connections.append(connection);
        m_store.setSecretsFor(connection.id, secrets);
        existing.insert(fingerprint);
        Logger::instance().info(
            QStringLiteral("connection %1 (%2) imported").arg(connection.id, connectionTypeId(connection.type)));
        ++result.added;
    }
    return result;
}

bool MainWindow::addImportedConnections(QList<ImportedConnection> imported,
                                        const QString& subscriptionId)
{
    const MergeResult result = mergeImportedConnections(imported, subscriptionId);
    if (result.added == 0) {
        if (result.skipped > 0) {
            QMessageBox::information(
                this, I18n::t("Import", "Импорт"),
                I18n::t("These connections are already in the list: %1. Nothing new was added.",
                        "Эти подключения уже есть в списке: %1. Новых не добавлено.")
                    .arg(result.skipped));
        } else {
            QMessageBox::warning(this, I18n::t("Import", "Импорт"),
                                 I18n::t("No connections were imported.", "Подключения не импортированы."));
        }
        return false;
    }
    persist();
    refreshAll();
    QString text = I18n::t("Imported connections: %1", "Импортировано подключений: %1").arg(result.added);
    if (result.skipped > 0)
        text += QStringLiteral(" ") + I18n::t("(already present: %1)", "(уже были в списке: %1)").arg(result.skipped);
    if (!result.warnings.isEmpty()) {
        text += QStringLiteral("\n\n") + I18n::t("Warnings:", "Предупреждения:") + QStringLiteral("\n")
            + result.warnings.mid(0, 8).join(QLatin1Char('\n'));
        if (result.warnings.size() > 8)
            text += QStringLiteral("\n… +%1").arg(result.warnings.size() - 8);
    }
    QMessageBox::information(this, I18n::t("Import", "Импорт"), text);
    return true;
}

void MainWindow::finishServerImport(const MergeResult& merged, int fetchedCount,
                                    const QStringList& errors, const QString& title)
{
    AppState& state = m_store.state();
    const QString primary = primaryConnectionId(state);
    int bound = 0;
    if (!primary.isEmpty()) {
        if (const RoutingProfile* profile = state.activeProfile())
            bound = bindUnboundRuleSlots(state, profile->id, primary);
    }
    if (bound > 0)
        Logger::instance().info(
            QStringLiteral("quick add bound %1 unbound slot(s) to %2").arg(bound).arg(primary));
    persist();
    refreshAll();

    if (merged.added == 0 && fetchedCount == 0) {
        QMessageBox::warning(this, title,
                             I18n::t("Could not update subscriptions:\n%1",
                                     "Не удалось обновить подписки:\n%1")
                                 .arg(errors.isEmpty() ? I18n::t("no subscriptions found",
                                                                 "подписки не найдены")
                                                       : errors.join(QLatin1Char('\n'))));
        return;
    }

    const Connection* primaryConnection = state.connection(primary);
    const QString primaryName =
        primaryConnection ? primaryConnection->name : I18n::t("(none)", "(нет)");
    QString text;
    if (merged.added > 0) {
        text = I18n::t("Added servers: %1", "Добавлено серверов: %1").arg(merged.added);
        if (merged.skipped > 0)
            text += QStringLiteral(" ") + I18n::t("(already present: %1)", "(уже были в списке: %1)").arg(merged.skipped);
        text += QStringLiteral("\n") + I18n::t("Primary connection: %1", "Основное подключение: %1").arg(primaryName);
    } else {
        text = I18n::t("All servers from your subscriptions are already added (%1).",
                       "Все серверы из ваших подписок уже добавлены (%1).")
                   .arg(merged.skipped);
        if (!primary.isEmpty())
            text += QStringLiteral("\n") + I18n::t("Primary connection: %1", "Основное подключение: %1").arg(primaryName);
    }
    text += QStringLiteral("\n\n")
        + I18n::t("Next: tick the sites you need in Settings → “Which sites use VPN” and press “Save settings”.",
                  "Далее: отметьте нужные сайты в «Настройках» → «Для каких сайтов работает VPN» и нажмите "
                  "«Сохранить настройки».");
    if (!errors.isEmpty()) {
        text += QStringLiteral("\n\n") + I18n::t("Some subscriptions failed:", "Некоторые подписки не обновились:")
            + QStringLiteral("\n") + errors.mid(0, 4).join(QLatin1Char('\n'));
        if (errors.size() > 4)
            text += QStringLiteral("\n… +%1").arg(errors.size() - 4);
    }
    if (!merged.warnings.isEmpty()) {
        text += QStringLiteral("\n\n") + I18n::t("Warnings:", "Предупреждения:") + QStringLiteral("\n")
            + merged.warnings.mid(0, 5).join(QLatin1Char('\n'));
        if (merged.warnings.size() > 5)
            text += QStringLiteral("\n… +%1").arg(merged.warnings.size() - 5);
    }
    QMessageBox::information(this, title, text);
    showPage(4);
}

void MainWindow::addAllServers()
{
    AppState& state = m_store.state();
    const QString title = I18n::t("Add servers for me", "Добавить серверы за меня");

    if (state.subscriptions.isEmpty()) {
        QString initial;
        if (QClipboard* clipboard = QApplication::clipboard()) {
            const QString clip = clipboard->text().trimmed();
            if (isHttpUrl(QUrl(clip)) && !clip.contains(QRegularExpression(QStringLiteral("\\s"))))
                initial = clip;
        }
        bool ok = false;
        const QString prompt = I18n::t(
            "Paste your subscription link (http:// or https://).\n"
            "The app will download all available servers and add them automatically.\n\n"
            "No subscription? Use “Connections → Import files...” for .conf/.ovpn files.",
            "Вставьте ссылку на подписку (http:// или https://).\n"
            "Программа скачает все доступные серверы и добавит их автоматически.\n\n"
            "Нет подписки? Используйте «Подключения → Импорт файлов...» для файлов .conf/.ovpn.");
        const QString url = QInputDialog::getText(this, title, prompt, QLineEdit::Normal, initial, &ok)
                                .trimmed();
        if (!ok || url.isEmpty())
            return;
        const QUrl parsed(url);
        if (!isHttpUrl(parsed)) {
            QMessageBox::warning(this, title,
                                 I18n::t("Only http:// and https:// links are supported.",
                                         "Поддерживаются только ссылки http:// и https://."));
            return;
        }
        QString downloadError;
        const QString raw = downloadText(parsed, &downloadError);
        if (!downloadError.isEmpty()) {
            QMessageBox::warning(this, title,
                                 I18n::t("Could not download the subscription:\n%1",
                                         "Не удалось скачать подписку:\n%1")
                                     .arg(downloadError));
            return;
        }
        QString decodeError;
        const QString body = ConnectionImporter::decodeSubscription(raw, &decodeError);
        if (body.isEmpty()) {
            QMessageBox::warning(this, title, decodeError);
            return;
        }
        if (vpn::SubscriptionCompat::isProviderMessage(body)) {
            QMessageBox::warning(this, title, subscriptionLimitMessage());
            return;
        }
        QStringList parseWarnings;
        QList<ImportedConnection> imported;
        try {
            imported = ConnectionImporter::importText(body, parsed.host(), QString(), &parseWarnings);
        } catch (const RuleModelError& exception) {
            QMessageBox::warning(this, title, exception.message());
            return;
        }
        if (imported.isEmpty()) {
            QMessageBox::warning(
                this, title,
                I18n::t("The subscription contains no recognised servers.\n%1",
                        "Подписка не содержит распознанных серверов.\n%1")
                    .arg(parseWarnings.join(QLatin1Char('\n'))));
            return;
        }
        for (const QString& warning : parseWarnings)
            Logger::instance().warn(QStringLiteral("subscription: %1").arg(warning));
        Subscription subscription;
        subscription.id = ConnectionImporter::makeId(QStringLiteral("sub"), parsed.host());
        subscription.name = parsed.host();
        subscription.url = url;
        subscription.format = ConnectionImporter::formatName(ConnectionImporter::detectFormat(body));
        subscription.lastFetched = QDateTime::currentDateTimeUtc();
        subscription.importedCount = imported.size();
        state.subscriptions.append(subscription);
        Logger::instance().info(
            QStringLiteral("subscription fetched by quick add: %1 connections").arg(imported.size()));
        const MergeResult merged = mergeImportedConnections(imported, subscription.id);
        finishServerImport(merged, 1, {}, title);
        return;
    }

    QHash<QString, QList<int>> indicesByUrl;
    QStringList urlOrder;
    for (int i = 0; i < state.subscriptions.size(); ++i) {
        const QString url = state.subscriptions.at(i).url.trimmed();
        if (url.isEmpty())
            continue;
        if (!indicesByUrl.contains(url))
            urlOrder.append(url);
        indicesByUrl[url].append(i);
    }

    MergeResult total;
    int fetchedUrls = 0;
    QStringList errors;
    const QDateTime now = QDateTime::currentDateTimeUtc();
    for (const QString& url : urlOrder) {
        const QUrl parsed(url);
        const QList<int> subscriptionIndices = indicesByUrl.value(url);
        const QString displayName = state.subscriptions.at(subscriptionIndices.first()).name.isEmpty()
            ? parsed.host()
            : state.subscriptions.at(subscriptionIndices.first()).name;
        QString error;
        QString format;
        int importedCount = 0;
        QList<ImportedConnection> imported;
        if (!isHttpUrl(parsed)) {
            error = I18n::t("Only http:// and https:// links are supported.",
                            "Поддерживаются только ссылки http:// и https://.");
        } else {
            QString downloadError;
            const QString raw = downloadText(parsed, &downloadError);
            if (!downloadError.isEmpty()) {
                error = downloadError;
            } else {
                QString decodeError;
                const QString body = ConnectionImporter::decodeSubscription(raw, &decodeError);
                if (body.isEmpty()) {
                    error = decodeError;
                } else if (vpn::SubscriptionCompat::isProviderMessage(body)) {
                    error = subscriptionLimitMessage();
                } else {
                    QStringList parseWarnings;
                    try {
                        imported = ConnectionImporter::importText(body, parsed.host(), QString(),
                                                                  &parseWarnings);
                    } catch (const RuleModelError& exception) {
                        error = exception.message();
                    }
                    if (error.isEmpty() && imported.isEmpty()) {
                        error = I18n::t("the subscription contains no recognised servers",
                                        "подписка не содержит распознанных серверов");
                        if (!parseWarnings.isEmpty())
                            error += QStringLiteral(": ") + parseWarnings.mid(0, 3).join(QStringLiteral("; "));
                    }
                    if (error.isEmpty()) {
                        format = ConnectionImporter::formatName(ConnectionImporter::detectFormat(body));
                        importedCount = imported.size();
                    }
                }
            }
        }
        if (!error.isEmpty()) {
            for (int index : subscriptionIndices)
                state.subscriptions[index].lastError = error;
            errors.append(QStringLiteral("%1: %2").arg(displayName, error));
            Logger::instance().warn(QStringLiteral("subscription update failed: %1").arg(errors.last()));
            continue;
        }
        ++fetchedUrls;
        for (int index : subscriptionIndices) {
            Subscription& subscription = state.subscriptions[index];
            subscription.lastFetched = now;
            subscription.format = format;
            subscription.importedCount = importedCount;
            subscription.lastError.clear();
        }
        Logger::instance().info(QStringLiteral("subscription synced: %1 -> %2 server(s)")
                                    .arg(parsed.host())
                                    .arg(imported.size()));
        const MergeResult part =
            mergeImportedConnections(imported, state.subscriptions.at(subscriptionIndices.first()).id);
        total.added += part.added;
        total.skipped += part.skipped;
        total.warnings.append(part.warnings);
    }
    finishServerImport(total, fetchedUrls, errors, title);
}

void MainWindow::addConnection()
{
    Connection blank;
    blank.type = ConnectionType::WireGuard;
    blank.enabled = true;
    ConnectionDialog dialog(blank, {}, true, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    Connection connection = dialog.result();
    connection.id = ConnectionImporter::makeId(connectionTypeId(connection.type), connection.name);
    while (m_store.state().connection(connection.id)) {
        connection.id =
            ConnectionImporter::makeId(connectionTypeId(connection.type), connection.name);
    }
    const QJsonObject secrets = dialog.resultSecrets();
    connection.secrets = {};
    m_store.state().connections.append(connection);
    m_store.setSecretsFor(connection.id, secrets);
    persist();
    Logger::instance().info(QStringLiteral("connection %1 added manually").arg(connection.id));
    refreshAll();
}

void MainWindow::editSelectedConnection()
{
    if (!m_connTable || m_connTable->currentRow() < 0)
        return;
    AppState& state = m_store.state();
    const int row = m_connTable->currentRow();
    QTableWidgetItem* nameItem = m_connTable->item(row, 0);
    if (!nameItem)
        return;
    // Find the connection by its position in the table (rows mirror state order).
    if (row >= state.connections.size())
        return;
    Connection existing = state.connections.at(row);
    const QString id = existing.id;
    ConnectionDialog dialog(existing, m_store.secretsFor(id), false, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    Connection updated = dialog.result();
    updated.id = id;
    for (int i = 0; i < state.connections.size(); ++i) {
        if (state.connections.at(i).id == id) {
            state.connections[i] = updated;
            break;
        }
    }
    m_store.setSecretsFor(id, dialog.resultSecrets());
    persist();
    Logger::instance().info(QStringLiteral("connection %1 updated").arg(id));
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::deleteSelectedConnection()
{
    if (!m_connTable || m_connTable->currentRow() < 0)
        return;
    AppState& state = m_store.state();
    const int row = m_connTable->currentRow();
    if (row >= state.connections.size())
        return;
    const QString id = state.connections.at(row).id;
    const QString name = state.connections.at(row).name;
    if (!confirmAction(
            this, I18n::t("Delete connection", "Удалить подключение"),
            I18n::t("Delete connection \"%1\" and its secrets? Rules bound to it will be blocked.",
                    "Удалить подключение «%1» и его секреты? Правила, привязанные к нему, будут заблокированы.")
                .arg(name),
            I18n::t("Delete", "Удалить")))
        return;
    for (int i = 0; i < state.connections.size(); ++i) {
        if (state.connections.at(i).id == id) {
            state.connections.removeAt(i);
            break;
        }
    }
    m_store.removeSecretsFor(id);
    for (auto profileIt = state.bindings.begin(); profileIt != state.bindings.end(); ++profileIt) {
        for (auto slotIt = profileIt.value().begin(); slotIt != profileIt.value().end();) {
            if (slotIt.value() == id)
                slotIt = profileIt.value().erase(slotIt);
            else
                ++slotIt;
        }
    }
    persist();
    Logger::instance().info(QStringLiteral("connection %1 deleted").arg(id));
    refreshAll();
    restartCoreIfRunning();
}

void MainWindow::onToggleConnection()
{
    if (!m_connTable || m_connTable->currentRow() < 0)
        return;
    const int row = m_connTable->currentRow();
    AppState& state = m_store.state();
    if (row >= state.connections.size())
        return;
    const Connection& connection = state.connections.at(row);
    setConnectionEnabled(connection.id, !connection.enabled);
}

void MainWindow::setConnectionEnabled(const QString& connectionId, bool enabled)
{
    AppState& state = m_store.state();
    Connection* connection = state.connection(connectionId);
    if (!connection || connection->enabled == enabled)
        return;
    connection->enabled = enabled;
    persist();
    Logger::instance().info(
        QStringLiteral("connection %1 %2").arg(connectionId, enabled ? QStringLiteral("enabled")
                                                                      : QStringLiteral("disabled")));
    if (m_core->state() == CoreProcess::State::Running) {
        RoutingProfile* profile = state.activeProfile();
        if (profile) {
            for (const ConnectionSlot& slot : profile->connectionSlots) {
                if (state.boundConnectionId(profile->id, slot.ref) != connectionId)
                    continue;
                if (!m_selectorDefaults.contains(slot.ref)) {
                    Logger::instance().warn(
                        QStringLiteral("slot %1 is not part of the running config; restart routing to apply")
                            .arg(slot.ref));
                    continue;
                }
                m_core->setSelector(slotTag(slot.ref),
                                    enabled ? connectionTag(connectionId) : QStringLiteral("block"));
            }
        }
    }
    refreshConnectionsTable();
    refreshHome();
    updateTray();
}

void MainWindow::probeLatencies()
{
    if (m_probe)
        return;
    AppState& state = m_store.state();
    QList<Connection> connections;
    for (const Connection& connection : state.connections) {
        if (connection.enabled)
            connections.append(connection);
    }
    if (connections.isEmpty()) {
        QMessageBox::information(this, I18n::t("Check ping", "Проверка пинга"),
                                 I18n::t("No enabled connections to check.",
                                         "Нет включённых подключений для проверки."));
        return;
    }
    m_latencies.clear();
    statusBar()->showMessage(
        I18n::t("Checking ping for %1 servers...", "Проверка пинга %1 серверов...").arg(connections.size()),
        0);
    m_probe = new LatencyProbe(connections, this);
    connect(m_probe, &LatencyProbe::result, this, &MainWindow::onProbeResult);
    connect(m_probe, &LatencyProbe::finished, this, &MainWindow::onProbeFinished);
    m_probe->start();
}

void MainWindow::onProbeResult(const QString& connectionId, int delayMs, const QString& error)
{
    if (delayMs >= 0) {
        m_latencies.insert(connectionId, QStringLiteral("%1 %2").arg(delayMs).arg(I18n::t("ms", "мс")));
        Logger::instance().info(QStringLiteral("latency for %1: %2 ms").arg(connectionId).arg(delayMs));
    } else {
        m_latencies.insert(connectionId, I18n::t("n/a", "нет ответа"));
        Logger::instance().warn(QStringLiteral("latency for %1 failed: %2").arg(connectionId, error));
    }
    refreshConnectionsTable();
}

void MainWindow::onProbeFinished()
{
    m_probe = nullptr;
    statusBar()->showMessage(
        I18n::t("Ping check finished", "Проверка пинга завершена"), 4000);
    refreshAll();
}

void MainWindow::onDelayResult(const QString& tag, int delayMs, const QString& error)
{
    QString connectionId;
    QString slotRef;
    if (tag.startsWith(QStringLiteral("conn-"))) {
        connectionId = tag.mid(5);
    } else if (tag.startsWith(QStringLiteral("gate-"))) {
        slotRef = tag.mid(5);
        const RoutingProfile* profile = m_store.state().activeProfile();
        if (profile)
            connectionId = m_store.state().boundConnectionId(profile->id, slotRef);
    } else {
        return;
    }
    if (connectionId.isEmpty())
        return;
    if (delayMs >= 0) {
        m_latencies.insert(connectionId, QStringLiteral("%1 %2").arg(delayMs).arg(I18n::t("ms", "мс")));
        Logger::instance().info(
            QStringLiteral("latency for %1: %2 ms").arg(connectionId).arg(delayMs));
    } else {
        m_latencies.insert(connectionId, I18n::t("n/a", "нет ответа"));
        Logger::instance().warn(
            QStringLiteral("latency for %1 failed: %2").arg(connectionId, error));
    }
    refreshConnectionsTable();
    refreshHome();
}

// ---------------------------------------------------------------------------
// Log page
// ---------------------------------------------------------------------------

QWidget* MainWindow::buildLogPage()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(24, 20, 24, 20);
    layout->setSpacing(10);

    auto* title = new QLabel(I18n::t("Log", "Журнал"), page);
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 600;"));
    layout->addWidget(title);

    auto* topRow = new QHBoxLayout;
    topRow->addWidget(new QLabel(I18n::t("Level:", "Уровень:"), page));
    m_logFilter = new QComboBox(page);
    m_logFilter->addItem(I18n::t("All", "Все"), QStringLiteral("all"));
    m_logFilter->addItem(QStringLiteral("Error"), QStringLiteral("error"));
    m_logFilter->addItem(QStringLiteral("Warning"), QStringLiteral("warn"));
    m_logFilter->addItem(QStringLiteral("Info"), QStringLiteral("info"));
    m_logFilter->addItem(QStringLiteral("Debug"), QStringLiteral("debug"));
    m_logFilter->addItem(QStringLiteral("Trace"), QStringLiteral("trace"));
    connect(m_logFilter, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this](int) { refreshLog(); });
    topRow->addWidget(m_logFilter);
    topRow->addStretch(1);
    auto* refreshButton = new QPushButton(I18n::t("Refresh", "Обновить"), page);
    connect(refreshButton, &QPushButton::clicked, this, &MainWindow::refreshLog);
    auto* exportButton = new QPushButton(I18n::t("Export...", "Выгрузить..."), page);
    connect(exportButton, &QPushButton::clicked, this, [this]() {
        if (!m_logView)
            return;
        const QString path = QFileDialog::getSaveFileName(
            this, I18n::t("Export log", "Выгрузка журнала"),
            QDir(m_paths.logDir).filePath(QStringLiteral("vpnopenwrt-log.txt")),
            I18n::t("Text files (*.txt)", "Текстовые файлы (*.txt)"));
        if (path.isEmpty())
            return;
        QSaveFile file(path);
        if (!file.open(QIODevice::WriteOnly)) {
            QMessageBox::warning(this, I18n::t("Export log", "Выгрузка журнала"),
                                 I18n::t("Cannot write %1: %2", "Не удалось записать %1: %2")
                                     .arg(path, file.errorString()));
            return;
        }
        file.write(m_logView->toPlainText().toUtf8());
        if (!file.commit()) {
            QMessageBox::warning(this, I18n::t("Export log", "Выгрузка журнала"),
                                 I18n::t("Cannot save %1", "Не удалось сохранить %1").arg(path));
            return;
        }
        Logger::instance().info(QStringLiteral("log exported to %1").arg(path));
    });
    auto* folderButton = new QPushButton(I18n::t("Open log folder", "Открыть папку журнала"), page);
    connect(folderButton, &QPushButton::clicked, this, [this]() {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_paths.logDir));
    });
    topRow->addWidget(refreshButton);
    topRow->addWidget(exportButton);
    topRow->addWidget(folderButton);
    layout->addLayout(topRow);

    m_logView = new QPlainTextEdit(page);
    m_logView->setReadOnly(true);
    m_logView->setLineWrapMode(QPlainTextEdit::NoWrap);
    m_logView->setMaximumBlockCount(500);
    QFont font(QStringLiteral("Consolas"));
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(9);
    m_logView->setFont(font);
    layout->addWidget(m_logView, 1);

    auto* note = new QLabel(
        I18n::t("The log never contains private keys or passwords: exported rules and connection lists are "
                "allow-listed.",
                "Журнал не содержит приватных ключей и паролей: экспорт правил и списков подключений идёт "
                "по белому списку полей."),
        page);
    note->setWordWrap(true);
    note->setStyleSheet(QStringLiteral("color: #6b7280;"));
    layout->addWidget(note);

    refreshLog();
    return page;
}

QString MainWindow::logLine(const LogEntry& entry) const
{
    return QStringLiteral("%1 [%2] %3")
        .arg(entry.time.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")),
             logLevelDisplay(entry.level).toUpper(), entry.message);
}

bool MainWindow::logLevelPasses(LogLevel entryLevel) const
{
    if (!m_logFilter)
        return true;
    const QString filter = m_logFilter->currentData().toString();
    if (filter.isEmpty() || filter == QStringLiteral("all"))
        return true;
    return entryLevel >= logLevelFromId(filter);
}

void MainWindow::refreshLog()
{
    if (!m_logView)
        return;
    m_pendingLogText.clear();
    m_logFlushTimer.stop();
    QString batch;
    for (const LogEntry& entry : Logger::instance().recent(500)) {
        if (logLevelPasses(entry.level)) {
            batch.append(logLine(entry));
            batch.append(QLatin1Char('\n'));
        }
    }
    m_logView->setPlainText(batch.trimmed());
    m_logView->verticalScrollBar()->setValue(m_logView->verticalScrollBar()->maximum());
}

void MainWindow::appendLogEntry(const LogEntry& entry)
{
    if (!m_logView || !logLevelPasses(entry.level))
        return;
    m_pendingLogText.append(logLine(entry));
    m_pendingLogText.append(QLatin1Char('\n'));
    if (!m_logFlushTimer.isActive())
        m_logFlushTimer.start();
}

void MainWindow::flushPendingLogs()
{
    if (!m_logView || m_pendingLogText.isEmpty())
        return;
    m_logView->appendPlainText(m_pendingLogText.trimmed());
    m_pendingLogText.clear();
    m_logView->verticalScrollBar()->setValue(m_logView->verticalScrollBar()->maximum());
}

// ---------------------------------------------------------------------------
// Settings page
// ---------------------------------------------------------------------------

QWidget* MainWindow::buildSettingsPage()
{
    auto* page = new QWidget(this);
    auto* outer = new QVBoxLayout(page);
    outer->setContentsMargins(24, 20, 24, 20);
    outer->setSpacing(10);

    auto* title = new QLabel(I18n::t("Settings", "Настройки"), page);
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 600;"));
    outer->addWidget(title);

    auto* scroll = new QScrollArea(page);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* content = new QWidget(scroll);
    auto* form = new QFormLayout(content);
    form->setLabelAlignment(Qt::AlignLeft);
    form->setSpacing(10);

    // -- "Which sites use VPN" -------------------------------------------------
    auto* siteGroup =
        new QGroupBox(I18n::t("Which sites use VPN", "Для каких сайтов работает VPN"), content);
    auto* siteLayout = new QVBoxLayout(siteGroup);
    siteLayout->setSpacing(8);
    auto* siteIntro = new QLabel(
        I18n::t("Tick the sites that must work through VPN. Everything else opens directly, without VPN. "
                "The app links these sites to the chosen server automatically.",
                "Отметьте сайты, которые должны работать через VPN. Всё остальное открывается напрямую, "
                "без VPN. Программа сама привяжет эти сайты к выбранному серверу."),
        siteGroup);
    siteIntro->setWordWrap(true);
    siteLayout->addWidget(siteIntro);

    auto* siteConnRow = new QHBoxLayout;
    siteConnRow->setSpacing(8);
    auto* siteConnLabel = new QLabel(I18n::t("Server for these sites:", "Сервер для этих сайтов:"), siteGroup);
    m_setSiteConnection = new QComboBox(siteGroup);
    m_setSiteConnection->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    connect(m_setSiteConnection, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            [this](int) {
                if (!m_updatingUi)
                    updateSiteSummary();
            });
    m_setAddServersButton = new QPushButton(siteGroup);
    m_setAddServersButton->setCursor(Qt::PointingHandCursor);
    m_setAddServersButton->setStyleSheet(QStringLiteral(
        "QPushButton { background: #2563eb; color: white; font-weight: 600; border: none; "
        "border-radius: 6px; padding: 6px 12px; } QPushButton:hover { background: #1d4ed8; } "
        "QPushButton:disabled { background: #9ca3af; }"));
    connect(m_setAddServersButton, &QPushButton::clicked, this, &MainWindow::addAllServers);
    siteConnRow->addWidget(siteConnLabel);
    siteConnRow->addWidget(m_setSiteConnection, 1);
    siteConnRow->addWidget(m_setAddServersButton);
    siteLayout->addLayout(siteConnRow);

    auto* siteListsHeader = new QHBoxLayout;
    siteListsHeader->addWidget(new QLabel(I18n::t("Popular services and sites", "Популярные сервисы и сайты"), siteGroup), 1);
    m_sitePopularButton = new QPushButton(I18n::t("Popular sites", "Популярные сайты"), siteGroup);
    m_sitePopularButton->setToolTip(I18n::t("Tick YouTube, Telegram, Discord, Meta, X, AI services and Google",
                                            "Отметить YouTube, Telegram, Discord, Meta, X, AI-сервисы и Google"));
    m_siteClearButton = new QPushButton(I18n::t("Clear all", "Снять все"), siteGroup);
    siteListsHeader->addWidget(m_sitePopularButton);
    siteListsHeader->addWidget(m_siteClearButton);
    siteLayout->addLayout(siteListsHeader);

    auto* siteScroll = new QScrollArea(siteGroup);
    siteScroll->setWidgetResizable(true);
    siteScroll->setFrameShape(QFrame::StyledPanel);
    siteScroll->setMinimumHeight(170);
    siteScroll->setMaximumHeight(230);
    m_siteHost = new QWidget(siteScroll);
    m_siteGrid = new QGridLayout(m_siteHost);
    m_siteGrid->setContentsMargins(8, 6, 8, 6);
    m_siteGrid->setHorizontalSpacing(16);
    m_siteGrid->setVerticalSpacing(4);
    rebuildSiteGrid({});
    siteScroll->setWidget(m_siteHost);
    siteLayout->addWidget(siteScroll);
    connect(m_sitePopularButton, &QPushButton::clicked, this, [this]() {
        static const QStringList popular = {QStringLiteral("youtube"), QStringLiteral("telegram"),
                                            QStringLiteral("discord"), QStringLiteral("meta"),
                                            QStringLiteral("x-twitter"), QStringLiteral("ai"),
                                            QStringLiteral("google")};
        m_updatingUi = true;
        for (const QString& id : popular) {
            if (QCheckBox* check = m_siteChecks.value(id))
                check->setChecked(true);
        }
        m_updatingUi = false;
        updateSiteSummary();
    });
    connect(m_siteClearButton, &QPushButton::clicked, this, [this]() {
        m_updatingUi = true;
        for (QCheckBox* check : std::as_const(m_siteChecks))
            check->setChecked(false);
        if (m_setCustomSites)
            m_setCustomSites->clear();
        m_updatingUi = false;
        updateSiteSummary();
    });

    auto* customRow = new QHBoxLayout;
    customRow->setSpacing(8);
    auto* customLabel =
        new QLabel(I18n::t("Other sites (domains or links):", "Другие сайты (домены или ссылки):"), siteGroup);
    m_setCustomSites = new QLineEdit(siteGroup);
    m_setCustomSites->setPlaceholderText(QStringLiteral("example.com, https://site.ru, *.site.org"));
    connect(m_setCustomSites, &QLineEdit::textChanged, this, [this](const QString&) {
        if (!m_updatingUi)
            updateSiteSummary();
    });
    m_setAddCustomSite = new QPushButton(I18n::t("Add", "Добавить"), siteGroup);
    m_setAddCustomSite->setToolTip(I18n::t(
        "Add the domain to the list above; any link to this domain and its subdomains will work.",
        "Добавить домен в список выше; будут работать любые ссылки на этот домен и его поддомены."));
    connect(m_setAddCustomSite, &QPushButton::clicked, this, &MainWindow::addCustomSite);
    connect(m_setCustomSites, &QLineEdit::returnPressed, this, &MainWindow::addCustomSite);
    customRow->addWidget(customLabel);
    customRow->addWidget(m_setCustomSites, 1);
    customRow->addWidget(m_setAddCustomSite);
    siteLayout->addLayout(customRow);

    m_setSiteSummary = new QLabel(siteGroup);
    m_setSiteSummary->setWordWrap(true);
    m_setSiteSummary->setStyleSheet(QStringLiteral("color: #1f2937;"));
    siteLayout->addWidget(m_setSiteSummary);
    form->addRow(siteGroup);

    m_setLanguage = new QComboBox(content);
    m_setLanguage->addItem(I18n::t("System", "Системный"), QStringLiteral("system"));
    m_setLanguage->addItem(QStringLiteral("Русский"), QStringLiteral("ru"));
    m_setLanguage->addItem(QStringLiteral("English"), QStringLiteral("en"));
    form->addRow(I18n::t("Interface language", "Язык интерфейса"), m_setLanguage);

    m_setLaunchAtLogin = new QCheckBox(
        I18n::t("Launch at Windows sign-in (current user, no UAC)", "Запускать вместе с Windows (текущий пользователь, без UAC)"),
        content);
    form->addRow(QString(), m_setLaunchAtLogin);

    m_setMinimizeToTray = new QCheckBox(
        I18n::t("Minimize to tray instead of exiting", "Сворачивать в трей вместо выхода"), content);
    form->addRow(QString(), m_setMinimizeToTray);

    m_setRestoreConnections = new QCheckBox(
        I18n::t("Restore active routing on application start", "Восстанавливать активную маршрутизацию при запуске"),
        content);
    form->addRow(QString(), m_setRestoreConnections);

    m_setNotifications = new QCheckBox(
        I18n::t("Show Windows notifications", "Показывать уведомления Windows"), content);
    form->addRow(QString(), m_setNotifications);

    m_setLogLevel = new QComboBox(content);
    for (const QString& level : {QStringLiteral("trace"), QStringLiteral("debug"), QStringLiteral("info"),
                                 QStringLiteral("warn"), QStringLiteral("error")}) {
        m_setLogLevel->addItem(level, level);
    }
    form->addRow(I18n::t("Log level", "Уровень журнала"), m_setLogLevel);

    m_setIpv6Mode = new QComboBox(content);
    m_setIpv6Mode->addItem(I18n::t("Block IPv6 (recommended)", "Блокировать IPv6 (рекомендуется)"),
                           QStringLiteral("block"));
    m_setIpv6Mode->addItem(I18n::t("Tunnel IPv6 through the same rules", "Туннелировать IPv6 по тем же правилам"),
                           QStringLiteral("tunnel"));
    form->addRow(I18n::t("IPv6 mode", "Режим IPv6"), m_setIpv6Mode);

    m_setTunStack = new QComboBox(content);
    m_setTunStack->addItem(I18n::t("system (OS stack)", "system (стек ОС)"), QStringLiteral("system"));
    m_setTunStack->addItem(I18n::t("gvisor", "gvisor"), QStringLiteral("gvisor"));
    m_setTunStack->addItem(I18n::t("mixed (recommended)", "mixed (рекомендуется)"), QStringLiteral("mixed"));
    form->addRow(I18n::t("TUN stack", "Стек TUN"), m_setTunStack);

    m_setMtu = new QSpinBox(content);
    m_setMtu->setRange(576, 9000);
    m_setMtu->setSingleStep(10);
    form->addRow(I18n::t("TUN MTU", "MTU TUN-интерфейса"), m_setMtu);

    m_setPrivateBypass = new QCheckBox(
        I18n::t("Send private/LAN ranges directly (before rules)", "Private-диапазоны и локальные сети — напрямую (до правил)"),
        content);
    form->addRow(QString(), m_setPrivateBypass);

    m_setDnsHijack = new QCheckBox(
        I18n::t("Intercept DNS in the core (off — local networks and Revit work as without VPN)",
                "Перехватывать DNS ядром (выкл. — локальные сети и Revit работают как без VPN)"),
        content);
    form->addRow(QString(), m_setDnsHijack);

#ifndef Q_OS_ANDROID
    auto* coreRow = new QWidget(content);
    auto* coreLayout = new QHBoxLayout(coreRow);
    coreLayout->setContentsMargins(0, 0, 0, 0);
    m_setCorePath = new QLineEdit(coreRow);
    m_setCorePath->setPlaceholderText(I18n::t("(bundled core next to the executable)", "(встроенное ядро рядом с программой)"));
    auto* browseButton = new QPushButton(I18n::t("Browse...", "Обзор..."), coreRow);
    connect(browseButton, &QPushButton::clicked, this, &MainWindow::browseCorePath);
    coreLayout->addWidget(m_setCorePath, 1);
    coreLayout->addWidget(browseButton);
    form->addRow(I18n::t("sing-box core", "Ядро sing-box"), coreRow);
#endif

#ifdef Q_OS_ANDROID
    auto* serviceNote = new QLabel(
        I18n::t("Android TV: routing uses Android VpnService and the built-in sing-box core. "
                "Grant the VPN connection when Android asks. Autostart at boot is not available "
                "to regular TV apps.",
                "Android TV: маршрутизация работает через Android VpnService и встроенное ядро "
                "sing-box. При запросе Android разрешите VPN-соединение. Автозапуск при включении "
                "ТВ для обычных приложений недоступен."),
        content);
#elif defined(Q_OS_MAC)
    auto* serviceNote = new QLabel(
        I18n::t("macOS: creating a utun interface requires administrator rights for sing-box. "
                "When you enable routing, enter your macOS account password in the app's "
                "authorization dialog — the app is not restarted and keeps all settings and "
                "VPN keys. Launch at login is configured via a user LaunchAgent.",
                "macOS: создание utun-интерфейса требует прав администратора для sing-box. "
                "При включении маршрутизации введите пароль учётной записи macOS в окне "
                "авторизации — приложение не перезапускается и сохраняет все настройки и ключи "
                "доступа. Автозапуск настраивается через пользовательский LaunchAgent."),
        content);
    serviceNote->setWordWrap(true);
    serviceNote->setStyleSheet(QStringLiteral("color: #92400e;"));
    form->addRow(serviceNote);
#else
    auto* serviceNote = new QLabel(
        I18n::t("Privileged part: in this preview build the LocalSystem service and persistent WFP guard "
                "are not installed. Routing requires the core to be able to create a TUN adapter "
                "(run it with appropriate rights or install the service when available).",
                "Привилегированная часть: в этой предварительной сборке служба LocalSystem и постоянный "
                "WFP-guard не установлены. Для маршрутизации ядру нужны права на создание TUN-адаптера "
                "(запускайте с нужными правами или установите службу, когда она появится)."),
        content);
    serviceNote->setWordWrap(true);
    serviceNote->setStyleSheet(QStringLiteral("color: #92400e;"));
    form->addRow(serviceNote);
#endif

    auto* diagButton = new QPushButton(I18n::t("Self-diagnostics & repair",
                                               "Самодиагностика и восстановление"), content);
    connect(diagButton, &QPushButton::clicked, this, &MainWindow::showSelfDiagnostics);
    form->addRow(QString(), diagButton);

    auto* resetButton = new QPushButton(I18n::t("Reset keys & subscriptions",
                                                 "Сбросить ключи и подписки"), content);
    resetButton->setStyleSheet(QStringLiteral("QPushButton { color: #b91c1c; }"));
    connect(resetButton, &QPushButton::clicked, this, &MainWindow::resetKeysAndSubscriptions);
    form->addRow(QString(), resetButton);

#if !defined(Q_OS_ANDROID) && !defined(Q_OS_MAC)
    auto* bootRow = new QHBoxLayout;
    auto* bootButton = new QPushButton(
        AutoStart::hasBootTask()
            ? I18n::t("Disable startup at PC boot", "Отключить запуск при включении ПК")
            : I18n::t("Enable startup at PC boot (UAC)", "Запускать при включении ПК (UAC)"),
        content);
    connect(bootButton, &QPushButton::clicked, this, [this, bootButton]() {
        const bool enable = !AutoStart::hasBootTask();
        QString error;
        if (!AutoStart::requestBootTaskElevated(enable, &error)
            && !error.isEmpty()) {
            QMessageBox::warning(this, I18n::t("Startup", "Автозапуск"), error);
        }
        bootButton->setText(
            AutoStart::hasBootTask()
                ? I18n::t("Disable startup at PC boot", "Отключить запуск при включении ПК")
                : I18n::t("Enable startup at PC boot (UAC)", "Запускать при включении ПК (UAC)"));
    });
    bootRow->addWidget(bootButton);
    bootRow->addStretch(1);
    form->addRow(I18n::t("At computer startup", "При включении компьютера"), bootRow);
#endif

    scroll->setWidget(content);
    outer->addWidget(scroll, 1);

    // Keep the primary action visible at all times, outside the scroll area.
    auto* applyButton = new QPushButton(I18n::t("Save settings", "Сохранить настройки"), page);
    applyButton->setMinimumHeight(44);
    applyButton->setCursor(Qt::PointingHandCursor);
    applyButton->setStyleSheet(QStringLiteral(
        "QPushButton { background: #2563eb; color: white; font-size: 15px; font-weight: 600; "
        "border: none; border-radius: 8px; padding: 8px 18px; } "
        "QPushButton:hover { background: #1d4ed8; } QPushButton:pressed { background: #1e40af; }"));
    connect(applyButton, &QPushButton::clicked, this, &MainWindow::applySettings);
    outer->addWidget(applyButton);
    return page;
}

void MainWindow::refreshSettings()
{
    if (!m_setLanguage)
        return;
    const AppState& state = m_store.state();
    const AppSettings& s = state.settings;
    m_updatingUi = true;
    auto select = [](QComboBox* combo, const QString& value) {
        const int index = combo->findData(value);
        combo->setCurrentIndex(index >= 0 ? index : 0);
    };
    select(m_setLanguage, s.language);
    m_setLaunchAtLogin->setChecked(s.launchAtLogin);
    m_setMinimizeToTray->setChecked(s.minimizeToTray);
    m_setRestoreConnections->setChecked(s.restoreActiveConnections);
    m_setNotifications->setChecked(s.notifications);
    select(m_setLogLevel, s.logLevel);
    select(m_setIpv6Mode, s.ipv6Mode);
    select(m_setTunStack, s.tunStack);
    m_setMtu->setValue(s.tunMtu);
    m_setPrivateBypass->setChecked(s.privateRangesBypass);
    if (m_setDnsHijack)
        m_setDnsHijack->setChecked(s.dnsHijack);
    m_setCorePath->setText(s.corePath);

    const bool hasConnections = !state.connections.isEmpty();
    const RoutingProfile* profile = state.activeProfile();

    if (m_setSiteConnection) {
        m_setSiteConnection->clear();
        for (const Connection& connection : state.connections) {
            QString label = connection.name;
            if (!connection.enabled)
                label += QStringLiteral(" ") + I18n::t("(disabled)", "(выключено)");
            m_setSiteConnection->addItem(label, connection.id);
        }
        if (hasConnections) {
            QString preferred;
            if (profile) {
                preferred = state.boundConnectionId(profile->id, siteSettingsSlotRef());
                if (!state.connection(preferred)) {
                    preferred.clear();
                    for (const Rule& rule : profile->rules) {
                        if (!rule.enabled || rule.target.kind != TargetKind::Connection)
                            continue;
                        const QString bound =
                            state.boundConnectionId(profile->id, rule.target.connectionRef);
                        if (state.connection(bound)) {
                            preferred = bound;
                            break;
                        }
                    }
                }
            }
            const QString selected = primaryConnectionId(state, preferred);
            const int index = m_setSiteConnection->findData(selected);
            if (index >= 0)
                m_setSiteConnection->setCurrentIndex(index);
        } else {
            m_setSiteConnection->addItem(I18n::t("No servers yet", "Серверов пока нет"), QString());
        }
        m_setSiteConnection->setEnabled(hasConnections);
    }

    const SiteSelection selection = profile ? effectiveSiteSelection(*profile) : SiteSelection{};

    if (m_setAddServersButton) {
        if (state.subscriptions.isEmpty())
            m_setAddServersButton->setText(I18n::t("Add servers for me...", "Добавить серверы за меня..."));
        else
            m_setAddServersButton->setText(I18n::t("Update servers (%1)", "Обновить серверы (%1)")
                                               .arg(state.subscriptions.size()));
        m_setAddServersButton->setToolTip(
            I18n::t("Downloads all servers from your subscriptions and adds only new ones.",
                    "Скачивает все серверы из ваших подписок и добавляет только новые."));
    }
    const QStringList& savedCustomSites = state.settings.customSites;
    for (auto it = m_siteChecks.begin(); it != m_siteChecks.end(); ++it) {
        it.value()->setEnabled(hasConnections);
        if (const QString domain = customSiteDomain(it.key()); !domain.isEmpty())
            it.value()->setChecked(selection.domains.contains(domain));
        else
            it.value()->setChecked(selection.lists.contains(it.key()));
    }
    if (m_sitePopularButton)
        m_sitePopularButton->setEnabled(hasConnections);
    if (m_siteClearButton)
        m_siteClearButton->setEnabled(hasConnections);
    if (m_setAddCustomSite)
        m_setAddCustomSite->setEnabled(hasConnections);
    if (m_setCustomSites) {
        m_setCustomSites->setEnabled(hasConnections);
        QStringList plainDomains;
        for (const QString& domain : selection.domains) {
            if (!savedCustomSites.contains(domain))
                plainDomains.append(domain);
        }
        m_setCustomSites->setText(plainDomains.join(QStringLiteral(", ")));
        m_setCustomSites->setCursorPosition(0);
    }
    updateSiteSummary();
    m_updatingUi = false;
}

void MainWindow::rebuildSiteGrid(const QSet<QString>& checkedKeys)
{
    if (!m_siteGrid || !m_siteHost)
        return;
    while (QLayoutItem* item = m_siteGrid->takeAt(0)) {
        if (QWidget* widget = item->widget())
            widget->deleteLater();
        delete item;
    }
    m_siteChecks.clear();

    const QList<ListInfo> catalogLists = m_catalog.sorted(I18n::language());
    const QStringList customSites = m_store.state().settings.customSites;
    const int total = catalogLists.size() + customSites.size();
    const int rows = std::max(1, (total + 1) / 2);

    for (int i = 0; i < catalogLists.size(); ++i) {
        const ListInfo& info = catalogLists.at(i);
        auto* check = new QCheckBox(info.names.display(I18n::language()), m_siteHost);
        const int count = m_lists.count(info.id);
        if (count > 0) {
            check->setToolTip(I18n::t("%1 address patterns", "Шаблонов адресов: %1").arg(count));
        }
        check->setChecked(checkedKeys.contains(info.id));
        connect(check, &QCheckBox::toggled, this, [this](bool) {
            if (!m_updatingUi)
                updateSiteSummary();
        });
        m_siteChecks.insert(info.id, check);
        m_siteGrid->addWidget(check, i % rows, i / rows);
    }

    for (int j = 0; j < customSites.size(); ++j) {
        const QString& domain = customSites.at(j);
        const QString key = customSiteKey(domain);
        auto* check = new QCheckBox(domain, m_siteHost);
        check->setToolTip(I18n::t("Any link to %1 and its subdomains",
                                  "Любая ссылка на %1 и её поддомены").arg(domain));
        check->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(check, &QCheckBox::customContextMenuRequested, this,
                [this, domain](const QPoint&) {
                    QMenu menu(this);
                    QAction* remove = menu.addAction(I18n::t("Remove from list", "Убрать из списка"));
                    if (menu.exec(QCursor::pos()) == remove)
                        removeCustomSite(domain);
                });
        check->setChecked(checkedKeys.contains(key));
        connect(check, &QCheckBox::toggled, this, [this](bool) {
            if (!m_updatingUi)
                updateSiteSummary();
        });
        m_siteChecks.insert(key, check);
        const int position = catalogLists.size() + j;
        m_siteGrid->addWidget(check, position % rows, position / rows);
    }
    m_siteGrid->setRowStretch(rows, 1);
}

void MainWindow::addCustomSite()
{
    if (!m_setCustomSites)
        return;
    QStringList errors;
    const QStringList domains = parseSiteDomains(m_setCustomSites->text(), &errors);
    QStringList& stored = m_store.state().settings.customSites;
    QStringList added;
    for (const QString& domain : domains) {
        if (!stored.contains(domain)) {
            stored.append(domain);
            added.append(domain);
        }
    }
    if (added.isEmpty()) {
        if (!errors.isEmpty()) {
            m_setCustomSites->setText(errors.join(QStringLiteral(", ")));
            statusBar()->showMessage(
                I18n::t("Invalid addresses: %1", "Некорректные адреса: %1")
                    .arg(errors.mid(0, 3).join(QStringLiteral("; "))), 6000);
        } else {
            statusBar()->showMessage(
                I18n::t("These domains are already in the list", "Эти домены уже есть в списке"),
                4000);
        }
        return;
    }
    m_setCustomSites->setText(errors.join(QStringLiteral(", ")));
    QSet<QString> checked;
    for (auto it = m_siteChecks.constBegin(); it != m_siteChecks.constEnd(); ++it) {
        if (it.value()->isChecked())
            checked.insert(it.key());
    }
    for (const QString& domain : added)
        checked.insert(customSiteKey(domain));
    rebuildSiteGrid(checked);
    updateSiteSummary();
    statusBar()->showMessage(
        I18n::t("Added %1 domain(s) to the list. Press “Save settings” to apply.",
                "Добавлено доменов: %1. Нажмите «Сохранить настройки», чтобы применить.")
            .arg(added.size()), 6000);
}

void MainWindow::removeCustomSite(const QString& domain)
{
    m_store.state().settings.customSites.removeAll(domain);
    QSet<QString> checked;
    for (auto it = m_siteChecks.constBegin(); it != m_siteChecks.constEnd(); ++it) {
        if (it.value()->isChecked())
            checked.insert(it.key());
    }
    checked.remove(customSiteKey(domain));
    rebuildSiteGrid(checked);
    updateSiteSummary();
    statusBar()->showMessage(
        I18n::t("Removed %1 from the list. Press “Save settings” to apply.",
                "%1 убран из списка. Нажмите «Сохранить настройки», чтобы применить.")
            .arg(domain), 6000);
}

void MainWindow::updateSiteSummary()
{
    if (!m_setSiteSummary)
        return;
    const AppState& state = m_store.state();
    const bool hasConnections = !state.connections.isEmpty();
    int selectedLists = 0;
    for (auto it = m_siteChecks.constBegin(); it != m_siteChecks.constEnd(); ++it) {
        if (it.value()->isChecked() && customSiteDomain(it.key()).isEmpty())
            ++selectedLists;
    }
    QStringList domainErrors;
    const QStringList plainDomains =
        parseSiteDomains(m_setCustomSites ? m_setCustomSites->text() : QString(), &domainErrors);
    QSet<QString> domainSet(plainDomains.begin(), plainDomains.end());
    for (auto it = m_siteChecks.constBegin(); it != m_siteChecks.constEnd(); ++it) {
        const QString domain = customSiteDomain(it.key());
        if (!domain.isEmpty() && it.value()->isChecked())
            domainSet.insert(domain);
    }
    const int domainCount = domainSet.size();

    QStringList parts;
    if (!hasConnections) {
        parts << I18n::t("No servers yet. Press “Add servers for me” above — the app will add all servers from your subscription.",
                         "Серверов пока нет. Нажмите «Добавить серверы за меня» выше — программа добавит все серверы из подписки.");
    }
    if (!hasConnections && selectedLists == 0 && domainCount == 0) {
        // The first line already explains what to do.
    } else if (selectedLists == 0 && domainCount == 0) {
        parts << I18n::t("No sites selected: all traffic goes directly, without VPN.",
                         "Сайты не выбраны: весь трафик идёт напрямую, без VPN.");
    } else {
        QString line = I18n::t("Through VPN: %1 site group(s) and %2 own domain(s).",
                               "Через VPN: групп сайтов — %1, своих доменов — %2.")
                           .arg(selectedLists)
                           .arg(domainCount);
        if (hasConnections && m_setSiteConnection) {
            const QString connectionId = m_setSiteConnection->currentData().toString();
            if (const Connection* connection = state.connection(connectionId))
                line += QStringLiteral(" ") + I18n::t("Server: %1.", "Сервер: %1.").arg(connection->name);
        }
        parts << line;
        parts << I18n::t("All other sites open directly. Press “Save settings” to apply.",
                         "Все остальные сайты открываются напрямую. Нажмите «Сохранить настройки», чтобы применить.");
    }
    if (!domainErrors.isEmpty()) {
        parts << I18n::t("Check these addresses: %1", "Проверьте эти адреса: %1")
                     .arg(domainErrors.mid(0, 3).join(QStringLiteral("; ")));
    }
    m_setSiteSummary->setText(parts.join(QLatin1Char('\n')));
}

void MainWindow::browseCorePath()
{
    const QString path = QFileDialog::getOpenFileName(
        this, I18n::t("Select sing-box executable", "Выберите исполняемый файл sing-box"),
        QFileInfo(m_setCorePath->text()).absolutePath().isEmpty()
            ? m_paths.exeDir
            : QFileInfo(m_setCorePath->text()).absolutePath(),
        I18n::t("Executables (*.exe);;All files (*)", "Исполняемые файлы (*.exe);;Все файлы (*)"));
    if (!path.isEmpty())
        m_setCorePath->setText(QDir::toNativeSeparators(path));
}

void MainWindow::applySettings()
{
    if (!m_setLanguage)
        return;
    QElapsedTimer applyTimer;
    applyTimer.start();
    AppState& state = m_store.state();
    AppSettings& s = state.settings;
    const AppSettings old = s;

    QStringList siteErrors;
    QStringList customDomains =
        parseSiteDomains(m_setCustomSites ? m_setCustomSites->text() : QString(), &siteErrors);
    if (!siteErrors.isEmpty()) {
        QMessageBox::warning(
            this, I18n::t("Settings", "Настройки"),
            I18n::t("Some addresses in “Other sites” are not valid domains:\n%1\n\n"
                    "Fix them and press “Save settings” again.\n"
                    "Examples: example.com, https://site.ru/page, *.site.org",
                    "Некоторые адреса в поле «Другие сайты» не являются корректными доменами:\n%1\n\n"
                    "Исправьте их и нажмите «Сохранить настройки» ещё раз.\n"
                    "Примеры: example.com, https://site.ru/page, *.site.org")
                .arg(siteErrors.mid(0, 6).join(QLatin1Char('\n'))));
        return;
    }
    QStringList selectedLists;
    for (const ListInfo& info : m_catalog.sorted(QStringLiteral("en"))) {
        if (QCheckBox* check = m_siteChecks.value(info.id); check && check->isChecked())
            selectedLists.append(info.id);
    }
    for (auto it = m_siteChecks.constBegin(); it != m_siteChecks.constEnd(); ++it) {
        const QString domain = customSiteDomain(it.key());
        if (!domain.isEmpty() && it.value()->isChecked() && !customDomains.contains(domain))
            customDomains.append(domain);
    }
    const QString siteConnectionId = m_setSiteConnection && m_setSiteConnection->isEnabled()
        ? m_setSiteConnection->currentData().toString()
        : QString();

    const bool newLaunch = m_setLaunchAtLogin->isChecked();
    if (newLaunch != AutoStart::isEnabled()) {
        QString autoError;
        if (!AutoStart::setEnabled(newLaunch, &autoError)) {
            QMessageBox::warning(this, I18n::t("Settings", "Настройки"), autoError);
            m_setLaunchAtLogin->setChecked(AutoStart::isEnabled());
            return;
        }
    }

    s.language = m_setLanguage->currentData().toString();
    s.launchAtLogin = newLaunch;
    s.minimizeToTray = m_setMinimizeToTray->isChecked();
    s.restoreActiveConnections = m_setRestoreConnections->isChecked();
    s.notifications = m_setNotifications->isChecked();
    s.logLevel = m_setLogLevel->currentData().toString();
    s.ipv6Mode = m_setIpv6Mode->currentData().toString();
    if (s.ipv6Mode == QStringLiteral("tunnel") && !systemHasGlobalIpv6()) {
        s.ipv6Mode = QStringLiteral("block");
        QMessageBox::warning(
            this, I18n::t("Settings", "Настройки"),
            I18n::t("No global IPv6 address is available on this computer. "
                    "IPv6 is kept blocked so direct sites such as Yandex work normally.",
                    "На этом компьютере нет глобального IPv6-адреса. "
                    "IPv6 оставлен заблокированным, чтобы прямой интернет (например, Яндекс) работал нормально."));
    }
    s.tunStack = m_setTunStack->currentData().toString();
    s.tunMtu = m_setMtu->value();
    s.privateRangesBypass = m_setPrivateBypass->isChecked();
    s.dnsHijack = m_setDnsHijack ? m_setDnsHijack->isChecked() : false;
    s.corePath = m_setCorePath->text().trimmed();

    RoutingProfile* profile = state.activeProfile();
    SiteSyncResult siteResult;
    if (profile) {
        resolveRuleConflicts(*profile, m_lists.patterns);
        siteResult = applySiteSelection(state, profile->id, selectedLists, customDomains,
                                        siteConnectionId, m_catalog.ids());
        if (siteResult.changed) {
            Logger::instance().info(
                QStringLiteral("site settings applied: +%1/-%2 lists, +%3/-%4 domains, "
                               "%5 binding(s) changed, %6 rule(s) removed")
                    .arg(siteResult.listsAdded)
                    .arg(siteResult.listsRemoved)
                    .arg(siteResult.domainsAdded)
                    .arg(siteResult.domainsRemoved)
                    .arg(siteResult.bindingsChanged)
                    .arg(siteResult.rulesRemoved));
        }
    }

    I18n::setLanguage(s.resolvedLanguage());
    Logger::instance().setLevel(logLevelFromId(s.logLevel));
    persist();

    const bool coreChanged = old.ipv6Mode != s.ipv6Mode || old.tunStack != s.tunStack
        || old.tunMtu != s.tunMtu || old.privateRangesBypass != s.privateRangesBypass
        || old.dnsHijack != s.dnsHijack || old.corePath != s.corePath || siteResult.changed;
    const bool languageChanged = old.resolvedLanguage() != s.resolvedLanguage();
    if (languageChanged)
        rebuildUi();
    else
        refreshAll();
    m_lastApplyMs = applyTimer.elapsed();
    const QString timing =
        QStringLiteral("applySettings finished in %1 ms (coreChanged=%2)")
            .arg(m_lastApplyMs).arg(coreChanged ? 1 : 0);
    if (m_lastApplyMs > 1000)
        Logger::instance().warn(timing);
    else
        Logger::instance().info(timing);
    statusBar()->showMessage(I18n::t("Settings saved", "Настройки сохранены"), 4000);
    if (coreChanged)
        restartCoreIfRunning();
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

void MainWindow::showWindow()
{
    showNormal();
    raise();
    activateWindow();
}

QString MainWindow::resolvedCorePath() const
{
#ifdef Q_OS_ANDROID
    return QStringLiteral("sing-box 1.14.12 (Android VpnService)");
#endif
    const QString configured = m_store.state().settings.corePath.trimmed();
    if (!configured.isEmpty())
        return configured;
    return m_paths.bundledCorePath();
}

bool MainWindow::persist()
{
    QString error;
    if (!m_store.save(&error)) {
        Logger::instance().error(QStringLiteral("failed to save state: %1").arg(error));
        statusBar()->showMessage(I18n::t("Failed to save state: %1", "Не удалось сохранить состояние: %1")
                                     .arg(error),
                                 6000);
        return false;
    }
    return true;
}

void MainWindow::notify(const QString& title, const QString& body, bool warning)
{
#ifdef Q_OS_ANDROID
    Q_UNUSED(warning);
    if (m_store.state().settings.notifications && statusBar())
        statusBar()->showMessage(title + QStringLiteral(": ") + body, 4000);
    return;
#endif
    if (!m_store.state().settings.notifications || !m_tray
        || !QSystemTrayIcon::isSystemTrayAvailable())
        return;
    m_tray->showMessage(title, body,
                        warning ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information, 4000);
}

void MainWindow::toggleRouting()
{
    if (m_core->isActive())
        stopRouting();
    else
        startRouting();
}

bool MainWindow::startRouting()
{
    if (m_core->isActive())
        return false;
    AppState& state = m_store.state();
    if (state.settings.ipv6Mode == QStringLiteral("tunnel") && !systemHasGlobalIpv6()) {
        state.settings.ipv6Mode = QStringLiteral("block");
        Logger::instance().info(QStringLiteral("IPv6 unavailable before routing start; using block mode"));
    }
    RoutingProfile* profile = state.activeProfile();
    if (!profile) {
        QMessageBox::warning(this, I18n::t("Routing", "Маршрутизация"),
                             I18n::t("No routing profile is available.", "Нет доступного профиля правил."));
        return false;
    }

    QHash<QString, QJsonObject> secrets;
    for (const Connection& connection : state.connections)
        secrets.insert(connection.id, m_store.secretsFor(connection.id));

    GenerationOptions options;
    options.clashSecret = m_store.ensureClashSecret();
    options.clashPort = kClashPort;
    options.enableClashApi = true;

    Logger::instance().info(
        QStringLiteral("building sing-box config for profile '%1'").arg(profile->id));
    const GenerationResult generated =
        buildSingBoxConfig(*profile, state.connections, state.bindings.value(profile->id), secrets,
                           m_lists, state.settings, options);
    for (const QString& warning : generated.warnings)
        Logger::instance().warn(QStringLiteral("config: %1").arg(warning));
    if (!generated.errors.isEmpty()) {
        for (const QString& error : generated.errors)
            Logger::instance().error(QStringLiteral("config: %1").arg(error));
        QMessageBox::warning(this, I18n::t("Routing", "Маршрутизация"),
                             I18n::t("The configuration cannot be generated:\n%1",
                                     "Не удалось сформировать конфигурацию:\n%1")
                                 .arg(generated.errors.join(QLatin1Char('\n'))));
        state.settings.routingEnabled = false;
        persist();
        refreshAll();
        return false;
    }

    const QString corePath = resolvedCorePath();
#ifndef Q_OS_ANDROID
    if (!QFileInfo::exists(corePath)) {
#ifdef Q_OS_MAC
        const QString message = I18n::t(
            "The sing-box core was not found: %1\nSet the path to the sing-box binary in Settings.",
            "Ядро sing-box не найдено: %1\nУкажите путь к исполняемому файлу sing-box в Настройках.")
#else
        const QString message = I18n::t(
            "The sing-box core was not found: %1\nSet the path to sing-box.exe in Settings.",
            "Ядро sing-box не найдено: %1\nУкажите путь к sing-box.exe в Настройках.")
#endif
                                    .arg(corePath);
        Logger::instance().error(message);
        QMessageBox::warning(this, I18n::t("Routing", "Маршрутизация"), message);
        state.settings.routingEnabled = false;
        persist();
        refreshAll();
        return false;
    }
#endif

#ifdef Q_OS_MAC
    // Ask for the macOS account password in our own visible dialog before
    // starting the core (no hidden osascript prompt, no app relaunch).
    if (!m_core->canStartWithoutPassword()) {
        QInputDialog authDialog(this);
        authDialog.setWindowTitle(I18n::t("Administrator authorization", "Права администратора"));
        authDialog.setLabelText(I18n::t(
            "macOS requires administrator rights to create a TUN interface.\n"
            "Enter your macOS account password to start sing-box. The application "
            "will not be restarted; your settings and VPN keys stay intact.",
            "macOS требует прав администратора для создания TUN-интерфейса.\n"
            "Введите пароль учётной записи macOS для запуска sing-box. Приложение "
            "не перезапускается, настройки и ключи VPN остаются на месте."));
        authDialog.setTextEchoMode(QLineEdit::Password);
        authDialog.setOkButtonText(I18n::t("Start", "Запустить"));
        authDialog.setCancelButtonText(I18n::t("Cancel", "Отмена"));
        if (authDialog.exec() != QDialog::Accepted) {
            Logger::instance().info(QStringLiteral("core start cancelled by user"));
            state.settings.routingEnabled = false;
            persist();
            refreshAll();
            return false;
        }
        m_core->setSudoPassword(authDialog.textValue());
    } else {
        m_core->setSudoPassword(QString());
    }
#endif

    m_slotConnection.clear();
    for (const ConnectionSlot& slot : profile->connectionSlots) {
        if (generated.usableSlots.contains(slot.ref))
            m_slotConnection.insert(slot.ref, state.bindings.value(profile->id).value(slot.ref));
    }
    m_selectorDefaults = generated.selectorDefaults;
    state.settings.routingEnabled = true;
    persist();
    // Clear routes/adapter left behind by an abruptly closed core or Windows
    // Fast Startup before asking sing-box to create vpnopenwrt again.
    cleanupStaleTun(QStringLiteral("vpnopenwrt"), true);
    ++m_coreStarts;
    m_core->start(corePath, generated.config, m_paths.generatedConfigPath(),
                  m_store.ensureClashSecret(), options.clashPort);
    refreshHome();
    updateTray();
    return true;
}

void MainWindow::stopRouting()
{
    m_core->stop();
    cleanupStaleTun(QStringLiteral("vpnopenwrt"), false);
    m_store.state().settings.routingEnabled = false;
    m_slotConnection.clear();
    m_selectorDefaults.clear();
    persist();
    Logger::instance().info(QStringLiteral("routing disabled"));
    notify(I18n::t("Routing disabled", "Маршрутизация выключена"),
           I18n::t("All traffic goes directly.", "Весь трафик идёт напрямую."));
    refreshHome();
    refreshConnectionsTable();
    updateTray();
    refreshStatusBar();
}

void MainWindow::restartCoreIfRunning()
{
    if (!m_core->isActive())
        return;
    const bool wasEnabled = m_store.state().settings.routingEnabled;
    m_core->stop();
    if (wasEnabled && m_store.state().settings.routingEnabled)
        startRouting();
}

void MainWindow::onCoreStateChanged(CoreProcess::State state, const QString& detail)
{
#ifdef Q_OS_MAC
    // No privileged app relaunch on macOS: only the core requests authorization.
    m_permissionError = false;
    if (state == CoreProcess::State::Error && m_store.state().settings.routingEnabled) {
        m_store.state().settings.routingEnabled = false;
        persist();
    }
#else
    m_permissionError = state == CoreProcess::State::Error && isAdminRequiredError(detail);
#endif
    refreshHome();
    refreshConnectionsTable();
    updateTray();
    refreshStatusBar();
    if (state == CoreProcess::State::Running) {
        Logger::instance().info(QStringLiteral("routing enabled: core is running"));
        if (!m_store.state().settings.dnsHijack) {
            QTimer::singleShot(600, this, []() {
                clearTunDnsOverride(QStringLiteral("vpnopenwrt"));
            });
        }
        notify(I18n::t("Routing enabled", "Маршрутизация включена"),
               I18n::t("The sing-box core is running.", "Ядро sing-box работает."));
        if (m_core->state() == CoreProcess::State::Running)
            m_core->refreshConnections();
    } else if (state == CoreProcess::State::Error) {
        notify(I18n::t("Core error", "Ошибка ядра"), friendlyCoreError(detail), true);
    }
}

void MainWindow::onTrafficUpdated(qint64 upload, qint64 download)
{
    m_uploadTotal = upload;
    m_downloadTotal = download;
    if (m_trafficLabel) {
        m_trafficLabel->setText(I18n::t("Traffic via core: ↓ %1  ↑ %2", "Трафик через ядро: ↓ %1  ↑ %2")
                                    .arg(formatBytes(m_downloadTotal), formatBytes(m_uploadTotal)));
    }
}

void MainWindow::onActiveProfileChanged(const QString& profileId)
{
    AppState& state = m_store.state();
    if (!state.profile(profileId) || state.activeProfileId == profileId)
        return;
    state.activeProfileId = profileId;
    state.settings.activeProfileId = profileId;
    persist();
    Logger::instance().info(QStringLiteral("active profile: %1").arg(profileId));
    restartCoreIfRunning();
    refreshAll();
}

void MainWindow::quitApplication()
{
    if (m_quitting)
        return;
    m_quitting = true;
    Logger::instance().info(QStringLiteral("exit requested by user"));
    if (m_core->isActive() || m_core->state() != CoreProcess::State::Stopped)
        m_core->stop();
    persist();
    if (m_tray)
        m_tray->hide();
    QCoreApplication::quit();
}

void MainWindow::relaunchElevated()
{
#ifdef Q_OS_ANDROID
    return;
#elif defined(Q_OS_MAC)
    // Deliberately disabled on macOS: restarting the GUI with root privileges
    // created a separate /var/root profile (empty window, default English UI,
    // Keychain without the user's VPN keys). Only the core is authorized now.
    return;
#else
    const QString exe = QCoreApplication::applicationFilePath();
    QStringList args;
    for (const QString& arg : QCoreApplication::arguments().mid(1)) {
        if (arg != QStringLiteral("--autostart"))
            args.append(arg);
    }
    const std::wstring exeW = exe.toStdWString();
    const std::wstring argsW = args.join(QLatin1Char(' ')).toStdWString();
    const std::wstring dirW = QFileInfo(exe).absolutePath().toStdWString();
    const HINSTANCE result = ShellExecuteW(nullptr, L"runas", exeW.c_str(),
                                           argsW.empty() ? nullptr : argsW.c_str(),
                                           dirW.c_str(), SW_SHOWNORMAL);
    const quintptr code = reinterpret_cast<quintptr>(result);
    if (code <= 32) {
        if (code == 1223) // user cancelled UAC
            return;
        const QString message =
            I18n::t("Cannot restart as administrator: %1",
                    "Не удалось перезапустить от имени администратора: %1")
                .arg(QString::number(code));
        Logger::instance().error(message);
        QMessageBox::warning(this, I18n::t("Administrator rights", "Права администратора"), message);
        return;
    }
    Logger::instance().info(QStringLiteral("relaunching elevated by user request"));
    quitApplication();
#endif
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    if (m_quitting) {
        event->accept();
        return;
    }
#ifdef Q_OS_ANDROID
    // On TV there is no tray; Back/Exit closes the app and stops the VPN.
    quitApplication();
    event->accept();
    return;
#endif
    if (m_store.state().settings.minimizeToTray) {
        event->ignore();
        hide();
        if (!m_trayHintShown) {
            m_trayHintShown = true;
            notify(QStringLiteral("VPNOpenWRT"),
                   I18n::t("The application is minimized to the tray and keeps routing.",
                           "Приложение свёрнуто в трей и продолжает маршрутизацию."));
        }
        return;
    }
    event->ignore();
    quitApplication();
}

// ---------------------------------------------------------------------------
// Global refresh / tray
// ---------------------------------------------------------------------------

void MainWindow::refreshAll()
{
    refreshHome();
    refreshRules();
    refreshConnectionsTable();
    refreshBindings();
    refreshSettings();
    refreshLog();
    refreshStatusBar();
    updateTray();
}

void MainWindow::refreshStatusBar()
{
    if (!m_statusLabel)
        return;
    const RoutingProfile* profile = m_store.state().activeProfile();
    const QString profileName = profile ? profile->name.display(I18n::language()) : QStringLiteral("—");
    QString coreState;
    switch (m_core->state()) {
    case CoreProcess::State::Running:
        coreState = I18n::t("routing on", "маршрутизация включена");
        break;
    case CoreProcess::State::Starting:
        coreState = I18n::t("core starting", "запуск ядра");
        break;
    case CoreProcess::State::Error:
        coreState = I18n::t("core error", "ошибка ядра");
        break;
    case CoreProcess::State::Stopped:
    default:
        coreState = I18n::t("routing off", "маршрутизация выключена");
        break;
    }
    m_statusLabel->setText(
        QStringLiteral("%1 · %2 · %3").arg(profileName, coreState, I18n::t("no service", "без службы")));
}

void MainWindow::updateTray()
{
    IconState iconState = IconState::Off;
    QString status;
    switch (m_core->state()) {
    case CoreProcess::State::Running:
        iconState = IconState::On;
        status = I18n::t("Routing is on", "Маршрутизация включена");
        break;
    case CoreProcess::State::Starting:
        iconState = IconState::Starting;
        status = I18n::t("Core is starting", "Запуск ядра");
        break;
    case CoreProcess::State::Error:
        iconState = IconState::Error;
        status = I18n::t("Core error", "Ошибка ядра");
        break;
    case CoreProcess::State::Stopped:
    default:
        iconState = IconState::Off;
        status = I18n::t("Routing is off", "Маршрутизация выключена");
        break;
    }
    const QIcon icon = makeAppIcon(iconState);
    setWindowIcon(icon);
    if (m_tray) {
        m_tray->setIcon(icon);
        m_tray->setToolTip(QStringLiteral("VPNOpenWRT — %1").arg(status));
    }
    if (m_trayOpenAction)
        m_trayOpenAction->setText(I18n::t("Open", "Открыть"));
    if (m_trayQuitAction)
        m_trayQuitAction->setText(I18n::t("Exit", "Выход"));
    if (m_trayToggleAction) {
        const bool retry = m_core->state() == CoreProcess::State::Error
            && m_store.state().settings.routingEnabled;
        if (m_permissionError && m_core->state() == CoreProcess::State::Error) {
            m_trayToggleAction->setText(
                I18n::t("Run as administrator", "Запустить от имени администратора"));
        } else if (retry) {
            m_trayToggleAction->setText(
                I18n::t("Retry routing", "Повторить запуск маршрутизации"));
        } else {
            m_trayToggleAction->setText(
                m_core->isActive() ? I18n::t("Disable routing", "Выключить маршрутизацию")
                                   : I18n::t("Enable routing", "Включить маршрутизацию"));
        }
    }
}

void MainWindow::prepareStartup(bool launchedAtAutostart)
{
    AppSettings& settings = m_store.state().settings;
    if (settings.ipv6Mode == QStringLiteral("tunnel")) {
        const QString globalV6 = detectedGlobalIpv6();
        if (globalV6.isEmpty()) {
            settings.ipv6Mode = QStringLiteral("block");
            Logger::instance().info(QStringLiteral("no global IPv6 address on this system; IPv6 mode switched to block"));
            persist();
        } else {
            Logger::instance().info(QStringLiteral("global IPv6 detected: %1").arg(globalV6));
        }
    }
    if (settings.launchAtLogin
        && (!AutoStart::isEnabled()
            || AutoStart::registeredCommand() != AutoStart::commandLine())) {
        QString error;
        if (!AutoStart::setEnabled(true, &error))
            Logger::instance().warn(QStringLiteral("autostart repair failed: %1").arg(error));
        else
            Logger::instance().info(QStringLiteral("autostart registry entry repaired"));
    }
    if (AutoStart::hasBootTask() && !AutoStart::bootTaskMatchesCurrent()) {
        // After an update the ONSTART task still points to the previous bundle.
        QString error;
        if (AutoStart::requestBootTaskElevated(true, &error))
            Logger::instance().info(QStringLiteral("startup task repointed to current bundle"));
        else if (!error.isEmpty())
            Logger::instance().warn(QStringLiteral("startup task repair failed: %1").arg(error));
    }
    const bool startHidden = launchedAtAutostart && settings.launchAtLogin && settings.minimizeToTray;
    if (!startHidden) {
        showWindow();
    } else if (settings.notifications) {
        notify(QStringLiteral("VPNOpenWRT"),
               I18n::t("Started in the background. Use the tray icon to open the window.",
                       "Запущено в фоне. Откройте окно через значок в трее."));
    }
#ifndef Q_OS_MAC
    if (settings.routingEnabled && settings.restoreActiveConnections) {
        QTimer::singleShot(250, this, [this]() {
            if (m_store.state().settings.routingEnabled && !m_core->isActive())
                startRouting();
        });
    }
#endif
}

} // namespace vpn
