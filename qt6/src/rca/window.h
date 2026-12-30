#pragma once
#include "packetcore.h"
#include "workspacewindow.h"

namespace rca {
WorkspaceWindow *showWindow(const QVector<PacketRecord> &records, std::function<void(int)> locate);
}
