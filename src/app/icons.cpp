#include "icons.h"

#include <QPainter>
#include <QPainterPath>

namespace vpn {
namespace {

QColor colorFor(IconState state)
{
    switch (state) {
    case IconState::On:
        return QColor(0x16, 0xa3, 0x4a);
    case IconState::Starting:
        return QColor(0xd9, 0x77, 0x06);
    case IconState::Error:
        return QColor(0xdc, 0x26, 0x26);
    case IconState::Off:
    default:
        return QColor(0x6b, 0x72, 0x80);
    }
}

QPixmap render(IconState state, int size)
{
    QPixmap pixmap(size, size);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const QRectF bounds(1.0, 1.0, size - 2.0, size - 2.0);
    painter.setPen(Qt::NoPen);
    painter.setBrush(colorFor(state));
    painter.drawEllipse(bounds);

    // A white shield-like "V" mark: a check for on, a slash for off.
    QPen pen(Qt::white, qMax(1.6, size * 0.11), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    painter.setPen(pen);
    const qreal w = size;
    if (state == IconState::On) {
        QPainterPath path;
        path.moveTo(w * 0.28, w * 0.52);
        path.lineTo(w * 0.44, w * 0.68);
        path.lineTo(w * 0.73, w * 0.34);
        painter.drawPath(path);
    } else if (state == IconState::Error) {
        painter.drawLine(QPointF(w * 0.32, w * 0.32), QPointF(w * 0.68, w * 0.68));
        painter.drawLine(QPointF(w * 0.68, w * 0.32), QPointF(w * 0.32, w * 0.68));
    } else if (state == IconState::Starting) {
        QPainterPath path;
        path.moveTo(w * 0.30, w * 0.52);
        path.lineTo(w * 0.46, w * 0.52);
        path.lineTo(w * 0.46, w * 0.32);
        path.lineTo(w * 0.66, w * 0.52);
        path.lineTo(w * 0.46, w * 0.72);
        path.lineTo(w * 0.46, w * 0.52);
        painter.drawPath(path);
    } else {
        QPainterPath path;
        path.moveTo(w * 0.31, w * 0.36);
        path.lineTo(w * 0.50, w * 0.66);
        path.lineTo(w * 0.69, w * 0.36);
        painter.drawPath(path);
    }
    return pixmap;
}

} // namespace

QIcon makeAppIcon(IconState state)
{
    QIcon icon;
    for (int size : {16, 20, 24, 32, 48, 64, 128, 256})
        icon.addPixmap(render(state, size));
    return icon;
}

QPixmap makeTrayPixmap(IconState state, int size)
{
    return render(state, size);
}

} // namespace vpn
