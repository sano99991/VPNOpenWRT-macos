#pragma once

#include "appstate.h"
#include "coreprocess.h"
#include "lists.h"
#include "logger.h"
#include "paths.h"

#include <QElapsedTimer>
#include <QHash>
#include <QMainWindow>
#include <QSet>
#include <QStringList>

class LatencyProbe;
class QAction;
class QCheckBox;
class QGridLayout;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTimer;
class QSystemTrayIcon;
class QTableWidget;
class QTableWidgetItem;
class QWidget;

namespace vpn {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(AppPaths paths, QWidget* parent = nullptr);

    void prepareStartup(bool launchedAtAutostart);
    void showWindow();

protected:
    void closeEvent(QCloseEvent* event) override;

private:
    // construction
    void loadCatalogAndLists();
    void buildTray();
    void buildUi();
    void rebuildUi();
    QWidget* buildHomePage();
    QWidget* buildRulesPage();
    QWidget* buildConnectionsPage();
    QWidget* buildLogPage();
    QWidget* buildSettingsPage();

    // refresh
    void refreshAll();
    void refreshHome();
    void refreshRules();
    void refreshConflicts();
    void refreshConnectionsTable();
    void refreshBindings();
    void refreshSettings();
    void refreshLog();
    void refreshStatusBar();
    void updateTray();

    // routing lifecycle
    void toggleRouting();
    bool startRouting();
    void stopRouting();
    void restartCoreIfRunning();
    void onCoreStateChanged(CoreProcess::State state, const QString& detail);
    void onTrafficUpdated(qint64 upload, qint64 download);
    void onDelayResult(const QString& tag, int delayMs, const QString& error);
    void onToggleConnection();
    void setConnectionEnabled(const QString& connectionId, bool enabled);
    void quitApplication();
    void relaunchElevated();

    // model mutations
    struct MergeResult {
        int added = 0;
        int skipped = 0;
        QStringList warnings;
    };
    void onActiveProfileChanged(const QString& profileId);
    bool persist();
    void notify(const QString& title, const QString& body, bool warning = false);
    QString resolvedCorePath() const;
    void updateConnectionRowState(const QString& connectionId, bool enabled);
    MergeResult mergeImportedConnections(const QList<ImportedConnection>& imported,
                                         const QString& subscriptionId);
    bool addImportedConnections(QList<ImportedConnection> imported, const QString& subscriptionId);
    void addAllServers();
    void finishServerImport(const MergeResult& merged, int fetchedCount,
                            const QStringList& errors, const QString& title);

    // rules page handlers
    void addRule();
    void editSelectedRule();
    void deleteSelectedRule();
    void resolveConflicts();
    void showSelfDiagnostics();
    void repairRuntime();
    void resetKeysAndSubscriptions();
    void onRuleItemChanged(QTableWidgetItem* item);
    void addProfile();
    void deleteActiveProfile();
    void importRules();
    void exportRules();
    void runAddressCheck();

    // connections page handlers
    void importFromFiles();
    void importFromText();
    void importSubscription();
    void addConnection();
    void editSelectedConnection();
    void deleteSelectedConnection();
    void probeLatencies();
    void onProbeResult(const QString& connectionId, int delayMs, const QString& error);
    void onProbeFinished();
    void addSlot();
    void deleteSelectedSlot();
    void onBindingChanged(const QString& slotRef, const QString& connectionId);

    // settings handlers
    void applySettings();
    void browseCorePath();
    void addCustomSite();
    void removeCustomSite(const QString& domain);
    void rebuildSiteGrid(const QSet<QString>& checkedKeys);
    void updateSiteSummary();
    void showPage(int index);
    void appendLogEntry(const LogEntry& entry);
    void flushPendingLogs();
    QString logLine(const LogEntry& entry) const;
    bool logLevelPasses(LogLevel entryLevel) const;

    AppPaths m_paths;
    StateStore m_store;
    ListCatalog m_catalog;
    MaterializedLists m_lists;
    CoreProcess* m_core = nullptr;
    bool m_quitting = false;
    bool m_updatingUi = false;
    bool m_trayHintShown = false;
    bool m_permissionError = false;

    // tray
    QSystemTrayIcon* m_tray = nullptr;
    QAction* m_trayOpenAction = nullptr;
    QAction* m_trayToggleAction = nullptr;
    QAction* m_trayQuitAction = nullptr;
    QLabel* m_statusLabel = nullptr;

    // main navigation
    QListWidget* m_sidebar = nullptr;
    QStackedWidget* m_pages = nullptr;

    // home
    QPushButton* m_routeButton = nullptr;
    QLabel* m_routeStatusLabel = nullptr;
    QLabel* m_homeGuideLabel = nullptr;
    QPushButton* m_addAllButton = nullptr;
    QPushButton* m_chooseSitesButton = nullptr;
    QComboBox* m_homeProfileCombo = nullptr;
    QLabel* m_coreStateLabel = nullptr;
    QLabel* m_trafficLabel = nullptr;
    QTableWidget* m_homeConnTable = nullptr;
    QLabel* m_homeNoticeLabel = nullptr;

    // rules
    QComboBox* m_rulesProfileCombo = nullptr;
    QTableWidget* m_rulesTable = nullptr;
    QListWidget* m_conflictsList = nullptr;
    QLineEdit* m_checkInput = nullptr;
    QLineEdit* m_checkIp = nullptr;
    QLabel* m_checkResult = nullptr;
    QPushButton* m_editRuleButton = nullptr;
    QPushButton* m_deleteRuleButton = nullptr;
    QPushButton* m_resolveConflictsButton = nullptr;
    QPushButton* m_deleteProfileButton = nullptr;

    // connections
    QTableWidget* m_connTable = nullptr;
    QPushButton* m_editConnButton = nullptr;
    QPushButton* m_deleteConnButton = nullptr;
    QPushButton* m_updateServersButton = nullptr;
    LatencyProbe* m_probe = nullptr;
    QPushButton* m_toggleConnButton = nullptr;
    QTableWidget* m_slotsTable = nullptr;
    QPushButton* m_deleteSlotButton = nullptr;
    QHash<QString, QComboBox*> m_bindingCombos;

    // log
    QComboBox* m_logFilter = nullptr;
    QPlainTextEdit* m_logView = nullptr;
    QTimer m_logFlushTimer;
    QString m_pendingLogText;
    QTimer m_watchdogTimer;
    QElapsedTimer m_heartbeatTimer;
    qint64 m_lastApplyMs = 0;
    qint64 m_maxEventLoopLagMs = 0;
    int m_coreStarts = 0;

    // settings
    QComboBox* m_setSiteConnection = nullptr;
    QPushButton* m_setAddServersButton = nullptr;
    QPushButton* m_sitePopularButton = nullptr;
    QPushButton* m_siteClearButton = nullptr;
    QLineEdit* m_setCustomSites = nullptr;
    QPushButton* m_setAddCustomSite = nullptr;
    QLabel* m_setSiteSummary = nullptr;
    QWidget* m_siteHost = nullptr;
    QGridLayout* m_siteGrid = nullptr;
    QHash<QString, QCheckBox*> m_siteChecks;
    QComboBox* m_setLanguage = nullptr;
    QCheckBox* m_setLaunchAtLogin = nullptr;
    QCheckBox* m_setMinimizeToTray = nullptr;
    QCheckBox* m_setNotifications = nullptr;
    QCheckBox* m_setRestoreConnections = nullptr;
    QCheckBox* m_setPrivateBypass = nullptr;
    QCheckBox* m_setDnsHijack = nullptr;
    QComboBox* m_setLogLevel = nullptr;
    QComboBox* m_setIpv6Mode = nullptr;
    QComboBox* m_setTunStack = nullptr;
    QSpinBox* m_setMtu = nullptr;
    QLineEdit* m_setCorePath = nullptr;

    // runtime view state
    QHash<QString, QString> m_latencies; // connection id -> "123 ms"
    QHash<QString, QString> m_slotConnection; // usable slot -> connection id
    QHash<QString, QString> m_selectorDefaults;
    qint64 m_uploadTotal = 0;
    qint64 m_downloadTotal = 0;
};

} // namespace vpn
