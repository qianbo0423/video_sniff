#include "security/monitor.h"
#include "security/securitywindow.h"
#include "packetmodel.h"
#include <QApplication>
#include <QPointer>
#include <QEventLoop>
#include <QTemporaryDir>
#include <QTreeWidget>
#include <QTimer>
#include <cstdio>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d\n", __LINE__); ++errors; } } while (false)

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QTemporaryDir dir;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,dir.path());
    QCoreApplication::setOrganizationName("SniffTest");
    int errors = 0;
    security::Monitor monitor;
    PacketRecord r;
    r.srcIp = "2001:db8::1";
    r.dstIp = "ff02::1";
    r.proto = r.transport = "ICMPv6";
    r.timestamp = QDateTime::fromSecsSinceEpoch(100);
    r.len = 64;
    for (int i = 0; i < 99; ++i) monitor.append(r);
    CHECK(monitor.events.isEmpty());
    monitor.append(r);
    monitor.append(r);
    CHECK(monitor.events.size() == 1 && monitor.events.first().count == 1);
    CHECK(monitor.assets.size() == 1 && monitor.assets.value(r.srcIp).sent == 101*64);
    r.timestamp = r.timestamp.addSecs(60);
    monitor.append(r);
    CHECK(monitor.traffic.size() == 1 && monitor.traffic.first() == 64);
    CHECK(monitor.events.first().count == 1);

    auto http = [](QByteArray payload) {
        QByteArray frame = QByteArray::fromHex(
            "00112233445566778899aabb0800"
            "450000280000000040060000c0000201c0000202"
            "c001005000000000000000005010ffff00000000");
        frame[17] = char(40 + payload.size());
        frame += payload;
        PacketRecord result;
        PktCount stats;
        parseFrame(reinterpret_cast<const unsigned char *>(frame.constData()),
                   frame.size(), frame.size(), 1, QDateTime::currentDateTime(), result, stats);
        return result;
    };
    const auto ack = http({});
    const auto request = http("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    CHECK(ack.proto == "HTTP" && !ack.parsedHttp);
    CHECK(request.parsedHttp);
    monitor.append(ack);
    CHECK(monitor.events.size() == 1);
    monitor.append(request);
    CHECK(monitor.events.size() == 2);

    PacketModel model;
    model.appendBatch({r, ack});
    model.showCategory(PacketModel::FilterIcmp6);
    QWidget main;
    main.show();
    security::Selection selection;
    QPointer<WorkspaceWindow> window = security::showWindow(&main,model.records(),
        [&](security::Selection value){ selection = value; });
    CHECK(window->isWindow() && !window->parentWidget() && !QApplication::activeModalWidget());
    CHECK(main.isEnabled());
    model.appendBatch({request});
    QEventLoop loop;
    QTimer::singleShot(800,&loop,&QEventLoop::quit);
    loop.exec();
    QTreeWidget *events = nullptr;
    for (auto *tree : window->findChildren<QTreeWidget *>())
        if (tree->isVisible()) events = tree;
    if (!events || events->topLevelItemCount()!=1) return 1;
    events->itemActivated(events->topLevelItem(0),0);
    CHECK(window->isVisible());
    CHECK(selection.row == 2 && selection.ip == request.srcIp);
    nl::Plan plan;
    plan.endpoint = selection.ip;
    model.showCategory(PacketModel::FilterAll, plan);
    CHECK(model.rowCount() == 2 && model.visibleRow(2) == 1 && model.visibleRow(0) == -1);
    auto reply = ack;
    std::swap(reply.srcIp, reply.dstIp);
    model.appendBatch({reply, r});
    CHECK(model.rowCount() == 3);
    model.showCategory(PacketModel::FilterAll);
    CHECK(model.rowCount() == 5);
    model.clear();
    window->resetCapture();
    CHECK(events->topLevelItemCount()==0);
    window->resize(760,690);
    const auto size = window->size();
    window->close();
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    CHECK(!window && main.isVisible());
    window = security::showWindow(&main,model.records(),[](security::Selection){});
    CHECK(window->size()==size);
    window->close();
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    return errors;
}
