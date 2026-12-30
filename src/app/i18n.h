#pragma once

#include <QString>

class QDialogButtonBox;
class QWidget;

namespace vpn {

// Minimal two-language helper for UI strings. The interface language is
// resolved once from settings (ru/en) and applied to all widgets.
class I18n {
public:
    static void setLanguage(const QString& language);
    static QString language();
    static bool isRussian();
    static QString t(const char* english, const char* russian);
};

// Applies Russian/English captions to the standard dialog buttons because the
// Qt base translations are not shipped with the MinGW kits used for builds.
void translateDialogButtons(QDialogButtonBox* box);

// A question box with a caller-supplied confirm caption ("Delete", "Да", ...)
// and a localized Cancel button.
bool confirmAction(QWidget* parent, const QString& title, const QString& text,
                   const QString& confirmLabel);

} // namespace vpn
