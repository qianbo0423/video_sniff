#include <QApplication>
#include <QStyleFactory>

#include "mainwindow.h"

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setOrganizationName("sniff");
    app.setApplicationName("wdguard");
    app.setApplicationVersion("1.0.0");
#ifdef Q_OS_WIN
    app.setFont(QFont("Microsoft YaHei UI", 9));
#endif
    MainWindow window;
    window.show();
    return app.exec();
}
