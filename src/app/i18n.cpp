#include "i18n.h"

#include <QDialogButtonBox>
#include <QMessageBox>
#include <QPushButton>

namespace vpn {
namespace {
QString g_language = QStringLiteral("ru");
}

void I18n::setLanguage(const QString& language)
{
    g_language = language == QStringLiteral("en") ? QStringLiteral("en") : QStringLiteral("ru");
}

QString I18n::language()
{
    return g_language;
}

bool I18n::isRussian()
{
    return g_language == QStringLiteral("ru");
}

QString I18n::t(const char* english, const char* russian)
{
    return QString::fromUtf8(g_language == QStringLiteral("ru") ? russian : english);
}

void translateDialogButtons(QDialogButtonBox* box)
{
    if (!box)
        return;
    const struct {
        QDialogButtonBox::StandardButton standard;
        const char* english;
        const char* russian;
    } captions[] = {
        {QDialogButtonBox::Ok, "Save", "Сохранить"},
        {QDialogButtonBox::Cancel, "Cancel", "Отмена"},
        {QDialogButtonBox::Yes, "Yes", "Да"},
        {QDialogButtonBox::No, "No", "Нет"},
        {QDialogButtonBox::Close, "Close", "Закрыть"},
    };
    for (const auto& item : captions) {
        if (QPushButton* button = box->button(item.standard))
            button->setText(I18n::t(item.english, item.russian));
    }
}

bool confirmAction(QWidget* parent, const QString& title, const QString& text,
                   const QString& confirmLabel)
{
    QMessageBox box(QMessageBox::Question, title, text, QMessageBox::NoButton, parent);
    QPushButton* confirm = box.addButton(confirmLabel, QMessageBox::AcceptRole);
    QPushButton* cancel = box.addButton(I18n::t("Cancel", "Отмена"), QMessageBox::RejectRole);
    box.setDefaultButton(cancel);
    box.setEscapeButton(cancel);
    box.exec();
    return box.clickedButton() == confirm;
}

} // namespace vpn
