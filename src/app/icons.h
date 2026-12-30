#pragma once

#include <QIcon>
#include <QPixmap>

namespace vpn {

enum class IconState { Off, Starting, On, Error };

// Icons are painted in code so that tray/window state never depends on
// external image resources and updates instantly when routing changes.
QIcon makeAppIcon(IconState state);
QPixmap makeTrayPixmap(IconState state, int size = 32);

} // namespace vpn
