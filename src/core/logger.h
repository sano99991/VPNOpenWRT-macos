#pragma once

#include <QDateTime>
#include <QFile>
#include <QList>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QTimer>

namespace vpn {

enum class LogLevel { Trace = 0, Debug = 1, Info = 2, Warn = 3, Error = 4 };

struct LogEntry {
    QDateTime time;
    LogLevel level = LogLevel::Info;
    QString message;
};

QString logLevelId(LogLevel level);
LogLevel logLevelFromId(const QString& id);
QString logLevelDisplay(LogLevel level);

class Logger : public QObject {
    Q_OBJECT

public:
    static Logger& instance();

    void setFile(const QString& path);
    void setLevel(LogLevel level);
    LogLevel level() const;

    void log(LogLevel level, const QString& message);
    void trace(const QString& message) { log(LogLevel::Trace, message); }
    void debug(const QString& message) { log(LogLevel::Debug, message); }
    void info(const QString& message) { log(LogLevel::Info, message); }
    void warn(const QString& message) { log(LogLevel::Warn, message); }
    void error(const QString& message) { log(LogLevel::Error, message); }

    QList<LogEntry> recent(int limit = 500) const;
    void installMessageHandler();

signals:
    void messageLogged(const vpn::LogEntry& entry);

private:
    Logger();
    ~Logger() override;
    void rotateIfNeeded();
    void reopenFile();

    mutable QMutex m_mutex;
    QString m_path;
    QFile m_file;
    qint64 m_bytesSinceRotateCheck = 0;
    int m_linesSinceFlush = 0;
    QTimer m_flushTimer;
    LogLevel m_level = LogLevel::Warn;
    QList<LogEntry> m_recent;
};

} // namespace vpn

Q_DECLARE_METATYPE(vpn::LogEntry)
