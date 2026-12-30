#pragma once
#include "workspacewindow.h"
#include "packetcore.h"

namespace panorama {
class Window final : public WorkspaceWindow {
public:
    Window() : WorkspaceWindow("panorama",{1150,730}) {}
    std::function<bool(const QByteArray &)> importAssets;
    std::function<void(const QString &)> focusIp;
};
Window *showWindow(const QVector<PacketRecord> &records, std::function<void(int)> locate);
}
