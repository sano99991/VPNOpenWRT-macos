#include "logger.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QMetaType>
#include <QStringConverter>

namespace vpn {
namespace {

constexpr qint64 kMaxLogSize = 4 * 1024 * 1024;
constexpr int kMaxRecent = 500;
constexpr qint64 kRotateCheckBytes = 64 * 1024;
constexpr int kFlushEveryLines = 32;

const char* levelTag(LogLevel level)
{
    switch (level) {
    case LogLevel::Trace:
        return "TRACE";
    case LogLevel::Debug:
        return "DEBUG";
    case LogLevel::Info:
        return "INFO";
    case LogLevel::Warn:
        return "WARN";
    case LogLevel::Error:
        return "ERROR";
    }
    return "INFO";
}

} // namespace

QString logLevelId(LogLevel level)
{
    switch (level) {
    case LogLevel::Trace:
        return QStringLiteral("trace");
    case LogLevel::Debug:
        return QStringLiteral("debug");
    case LogLevel::Info:
        return QStringLiteral("info");
    case LogLevel::Warn:
        return QStringLiteral("warn");
    case LogLevel::Error:
        return QStringLiteral("error");
    }
    return QStringLiteral("warn");
}

LogLevel logLevelFromId(const QString& id)
{
    if (id == QStringLiteral("trace"))
        return LogLevel::Trace;
    if (id == QStringLiteral("debug"))
        return LogLevel::Debug;
    if (id == QStringLiteral("info"))
        return LogLevel::Info;
    if (id == QStringLiteral("warn") || id == QStringLiteral("warning"))
        return LogLevel::Warn;
    if (id == QStringLiteral("error"))
        return LogLevel::Error;
    return LogLevel::Warn;
}

QString logLevelDisplay(LogLevel level)
{
    switch (level) {
    case LogLevel::Trace:
        return QStringLiteral("Trace");
    case LogLevel::Debug:
        return QStringLiteral("Debug");
    case LogLevel::Info:
        return QStringLiteral("Info");
    case LogLevel::Warn:
        return QStringLiteral("Warning");
    case LogLevel::Error:
        return QStringLiteral("Error");
    }
    return QStringLiteral("Warning");
}

Logger& Logger::instance()
{
    static Logger logger;
    return logger;
}

Logger::Logger()
{
    m_flushTimer.setSingleShot(true);
    m_flushTimer.setInterval(400);
    connect(&m_flushTimer, &QTimer::timeout, this, [this]() {
        QMutexLocker locker(&m_mutex);
        if (m_file.isOpen())
            m_file.flush();
        m_linesSinceFlush = 0;
    });
}

Logger::~Logger()
{
    QMutexLocker locker(&m_mutex);
    if (m_file.isOpen())
        m_file.flush();
}

void Logger::reopenFile()
{
    if (m_file.isOpen())
        m_file.close();
    if (m_path.isEmpty())
        return;
    m_file.setFileName(m_path);
    m_file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text);
}

void Logger::setFile(const QString& path)
{
    QMutexLocker locker(&m_mutex);
    m_path = path;
    QDir().mkpath(QFileInfo(path).absolutePath());
    rotateIfNeeded();
    reopenFile();
    m_bytesSinceRotateCheck = 0;
    m_linesSinceFlush = 0;
    m_flushTimer.stop();
}

void Logger::setLevel(LogLevel level)
{
    QMutexLocker locker(&m_mutex);
    m_level = level;
}

LogLevel Logger::level() const
{
    QMutexLocker locker(&m_mutex);
    return m_level;
}

void Logger::rotateIfNeeded()
{
    if (m_path.isEmpty())
        return;
    if (m_file.isOpen()) {
        if (m_file.size() < kMaxLogSize)
            return;
        m_file.close();
    } else {
        const QFileInfo info(m_path);
        if (!info.exists() || info.size() < kMaxLogSize)
            return;
    }
    const QString backup1 = m_path + QStringLiteral(".1");
    const QString backup2 = m_path + QStringLiteral(".2");
    QFile::remove(backup2);
    QFile::rename(backup1, backup2);
    QFile::rename(m_path, backup1);
    reopenFile();
}

void Logger::log(LogLevel level, const QString& message)
{
    if (message.trimmed().isEmpty())
        return;

    LogEntry entry;
    entry.time = QDateTime::currentDateTime();
    entry.level = level;
    entry.message = message;

    bool notifyUi = false;
    {
        QMutexLocker locker(&m_mutex);
        if (level < m_level)
            return;
        if (m_recent.size() >= kMaxRecent)
            m_recent.removeFirst();
        m_recent.append(entry);

        if (m_file.isOpen()) {
            const QByteArray line = QStringLiteral("%1 [%2] %3\n")
                                        .arg(entry.time.toString(Qt::ISODateWithMs),
                                             QString::fromLatin1(levelTag(level)), message)
                                        .toUtf8();
            m_file.write(line);
            m_bytesSinceRotateCheck += line.size();
            if (++m_linesSinceFlush >= kFlushEveryLines) {
                m_file.flush();
                m_linesSinceFlush = 0;
            } else if (!m_flushTimer.isActive()) {
                m_flushTimer.start();
            }
            if (m_bytesSinceRotateCheck >= kRotateCheckBytes) {
                m_bytesSinceRotateCheck = 0;
                rotateIfNeeded();
            }
        }
        notifyUi = QCoreApplication::instance()
            && receivers(SIGNAL(messageLogged(vpn::LogEntry))) > 0;
    }

    if (notifyUi)
        emit messageLogged(entry);
}

QList<LogEntry> Logger::recent(int limit) const
{
    QMutexLocker locker(&m_mutex);
    if (limit <= 0 || limit >= m_recent.size())
        return m_recent;
    return m_recent.mid(m_recent.size() - limit);
}

void Logger::installMessageHandler()
{
    qRegisterMetaType<vpn::LogEntry>("vpn::LogEntry");
    qInstallMessageHandler([](QtMsgType type, const QMessageLogContext&, const QString& message) {
        LogLevel level = LogLevel::Info;
        switch (type) {
        case QtDebugMsg:
            level = LogLevel::Debug;
            break;
        case QtInfoMsg:
            level = LogLevel::Info;
            break;
        case QtWarningMsg:
            level = LogLevel::Warn;
            break;
        case QtCriticalMsg:
        case QtFatalMsg:
            level = LogLevel::Error;
            break;
        }
        Logger::instance().log(level, message);
    });
}

} // namespace vpn
