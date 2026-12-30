#pragma once
#include "packetcore.h"
#include <QHostAddress>
#include "workspacewindow.h"

namespace security {
struct Selection {
    QString ip;
    int row = -1;
};
WorkspaceWindow *showWindow(QWidget *parent, const QVector<PacketRecord> &records,
                            std::function<void(Selection)> navigate);
}
