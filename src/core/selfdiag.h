#pragma once

#include "paths.h"

#include <QString>

namespace vpn {

struct SelfDiagnosticsReport {
    QString text;
    bool healthy = true;
};

SelfDiagnosticsReport collectSelfDiagnostics(const AppPaths& paths,
                                             const QString& coreState,
                                             const QString& coreDetail,
                                             int coreStarts,
                                             qint64 lastApplyMs,
                                             qint64 maxEventLoopLagMs);

bool isFastStartupEnabled();

} // namespace vpn
