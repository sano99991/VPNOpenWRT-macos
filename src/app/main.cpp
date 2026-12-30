#include "i18n.h"
#include "icons.h"
#include "mainwindow.h"
#include "paths.h"
#include "singleinstance.h"

#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QMessageBox>
#include <QSystemTrayIcon>

#include <atomic>

namespace {

std::atomic<QObject*> g_window {nullptr};

QString instanceScope()
{
    return QStringLiteral("VPNOpenWRT-%1")
        .arg(qEnvironmentVariable("USER",
                                  qEnvironmentVariable("USERNAME", QStringLiteral("user"))));
}

void showExistingWindow()
{
    QMetaObject::invokeMethod(qApp, []() {
        if (auto* window = qobject_cast<vpn::MainWindow*>(g_window.load()))
            window->showWindow();
    }, Qt::QueuedConnection);
}

} // namespace

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("VPNOpenWRT"));
    app.setApplicationDisplayName(QStringLiteral("VPNOpenWRT"));
    app.setOrganizationName(QStringLiteral("VPNOpenWRT"));
    app.setApplicationVersion(QStringLiteral("1.0.0"));
    app.setWindowIcon(vpn::makeAppIcon(vpn::IconState::Off));
#ifdef Q_OS_ANDROID
    // 10-foot Android TV interface: larger text and visible DPAD focus rings.
    app.setStyleSheet(QStringLiteral(
        "QWidget { font-size: 17px; }"
        "QPushButton { min-height: 48px; padding: 8px 14px; }"
        "QPushButton:focus { border: 2px solid #60a5fa; }"
        "QListWidget::item:focus, QTreeWidget::item:focus, QTableWidget::item:focus "
        "{ border: 2px solid #60a5fa; }"
        "QComboBox, QLineEdit, QSpinBox { min-height: 44px; }"
        "QTabBar::tab { min-height: 44px; padding: 8px 16px; }"
        "QCheckBox::indicator { width: 24px; height: 24px; }"));
#endif

    const bool launchedAtAutostart = app.arguments().contains(QStringLiteral("--autostart"));
    qRegisterMetaType<vpn::LogEntry>("vpn::LogEntry");

    // Kernel mutex + DACL-protected named pipe: atomic against startup races and
    // works across elevated/non-elevated launches and after crashes.
    const auto instance = vpn::acquireSingleInstance(instanceScope(), showExistingWindow);
    if (!instance)
        return 0;

    vpn::AppPaths paths = vpn::AppPaths::resolve();
    QString dirError;
    paths.ensureDirectories(&dirError);
    if (!dirError.isEmpty()) {
        QMessageBox::warning(nullptr, QStringLiteral("VPNOpenWRT"), dirError);
    }

    vpn::MainWindow window(paths);
    g_window.store(&window);

    window.prepareStartup(launchedAtAutostart);

    // If the application has neither a visible window nor a tray icon there is
    // no way to reach it, so keep the window visible in that environment.
    const bool hasTray = QSystemTrayIcon::isSystemTrayAvailable();
    if (!hasTray && !window.isVisible())
        window.showWindow();

    const int result = app.exec();
    g_window.store(nullptr);
    return result;
}
