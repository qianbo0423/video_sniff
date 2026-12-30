#pragma once
#include "archive.h"
#include "workspacewindow.h"

namespace forensic {
struct Selection {
    QString path;
    Flow flow;
};
WorkspaceWindow *showWindow(QWidget *parent, const QString &device, const QString &description,
                            std::function<void(Selection)> navigate);
}
