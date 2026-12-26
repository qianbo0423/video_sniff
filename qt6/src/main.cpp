#include "mainwindow.h"
#include "packetcore.h"

#include <QApplication>
#include <QFont>
#include <QIcon>
#include <QStyleFactory>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName("sniff");
    QApplication::setApplicationName("SniffQt6");
    QApplication::setApplicationVersion(QStringLiteral("1.0.0"));
    QApplication::setStyle(QStyleFactory::create("Fusion"));

#ifdef Q_OS_WIN
    QFont font(QStringLiteral("Microsoft YaHei UI"));
    font.setPointSize(9);
    QApplication::setFont(font);
#else
    QFont font = QApplication::font();
    font.setPointSize(10);
    QApplication::setFont(font);
#endif

#ifdef Q_OS_WIN
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/mcf6.ico")));
#else
    // PNG works even when Qt's ICO image plugin is not installed.
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/mcf6.png")));
#endif

    qRegisterMetaType<PktCount>("PktCount");
    qRegisterMetaType<QVector<PacketRecord>>("QVector<PacketRecord>");

    MainWindow window;
    window.show();
    return app.exec();
}
