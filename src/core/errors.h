#pragma once

#include <QString>
#include <stdexcept>

namespace vpn {

class RuleModelError : public std::runtime_error {
public:
    explicit RuleModelError(const QString& message)
        : std::runtime_error(message.toStdString()), m_message(message) {}

    QString message() const { return m_message; }

private:
    QString m_message;
};

} // namespace vpn
