#pragma once
#include <QWidget>
#include <QSettings>
#include <QCloseEvent>
#include <functional>

// Parentless top-level windows can move and minimize independently.
class WorkspaceWindow : public QWidget {
public:
    explicit WorkspaceWindow(const QString &key, QSize initial)
        : geometryKey("windows/" + key)
    {
        setAttribute(Qt::WA_DeleteOnClose);
        resize(initial);
        restoreGeometry(QSettings().value(geometryKey).toByteArray());
    }
    static void focusWindow(QWidget *window)
    {
        if (!window) return;
        window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
        window->show();
        window->raise();
        window->activateWindow();
    }
    std::function<void()> resetCapture;
    std::function<void()> retranslate;
    std::function<void(QString,QString)> updateDevice;
protected:
    void changeEvent(QEvent *event) override
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && retranslate) retranslate();
    }
    void closeEvent(QCloseEvent *event) override
    {
        QSettings().setValue(geometryKey,saveGeometry());
        QWidget::closeEvent(event);
    }
private:
    QString geometryKey;
};
