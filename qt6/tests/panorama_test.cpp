#include "panorama.h"
#include <QApplication>
#include <QComboBox>
#include <QOpenGLWidget>
#include <QPushButton>
#include <QTranslator>
#include <cassert>
#include <QTimer>
#include <QFile>

int main(int argc,char **argv)
{
    QApplication app(argc,argv);
    QTranslator en;
    if (!en.load(":/i18n/sniff_en.qm")) return 1;
    QVector<PacketRecord> records;
    PacketRecord p;
    p.srcIp="192.0.2.10";
    p.srcPort=554;
    p.dstIp="192.0.2.5";
    p.proto="RTSP";
    p.len=1400;
    p.srcMac="02:00:00:00:00:01";
    records<<p;
    p.proto="RTP";
    p.rtp.valid=true;
    p.rtp.codec="H264";
    records<<p;
    p.rtp.valid=false;
    p.proto="TCP";
    for(int i=11;i<=18;++i) {
        p.srcIp="192.0.2."+QString::number(i);
        records<<p;
    }
    int hit=-1;
    auto *w=panorama::showWindow(records,[&](int row){hit=row;});
    app.processEvents();
    auto *combo=w->findChild<QComboBox*>();
    assert(combo->count()==11 && combo->itemText(1).contains("◆") && !combo->itemText(2).contains("◆"));
    combo->setCurrentIndex(1);
    app.installTranslator(&en);
    app.processEvents();
    assert(w->windowTitle()=="Network Panorama" && combo->currentIndex()==1);
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Go to video packet") b->click();
    assert(hit==1);
    assert(!w->importAssets("invalid"));
    assert(w->importAssets(R"({"hosts":[
        {"ip":"192.0.2.10","name":"East Gate","type":"bullet","model":"Demo 01","category":"cam"},
        {"ip":"192.0.2.12","name":"Lobby","type":"dome"},
        {"ip":"192.0.2.14","name":"Parking","type":"ptz"},
        {"ip":"192.0.2.18","vendor":"Hangzhou Hikvision Digital Technology Co.,Ltd.","category":"nvr"},
        {"ip":"192.0.2.30","hostname":"Hall","type":"fisheye"}
    ]})"));
    assert(combo->count()==12 && combo->itemText(4).contains("Hikvision"));
    w->focusIp("192.0.2.30");
    assert(combo->currentText().contains("Hall"));
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Go to latest packet") assert(!b->isEnabled());
    w->focusIp("192.0.2.10");
    assert(combo->currentText().contains("East Gate"));
    hit=-1;
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Go to video packet") b->click();
    assert(hit==1);
    auto *gl=w->findChild<QOpenGLWidget*>();
    if (gl && !gl->isValid()) return 2;
    qInfo("OpenGL active: %d",bool(gl));
    QEventLoop loop;
    QTimer::singleShot(180,&loop,&QEventLoop::quit);
    loop.exec();

    records.clear();
    w->resetCapture();
    assert(combo->count()==6);
    assert(w->importAssets(R"({"gateway":{"ip":"192.0.2.1"},"self":{"ip":"192.0.2.2"},"switches":[{"ip":"192.0.2.3"}],"hosts":[{"ip":"192.0.2.1","name":"Router"}]})"));
    assert(combo->count()==4 && combo->itemText(1).contains("Router"));
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Traffic view") {
            b->click();
            assert(b->text()=="Topology");
            b->click();
        }
    if (argc>2) {
        QFile input(argv[2]);
        assert(input.open(QIODevice::ReadOnly) && w->importAssets(input.readAll()));
        app.removeTranslator(&en);
        app.processEvents();
    }
    if (argc>1) w->grab().save(argv[1]);
    if (argc>2) { app.installTranslator(&en); app.processEvents(); }
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Clear inventory") b->click();
    assert(combo->count()==1 && combo->currentIndex()==0);
    for (int i=10;i<70;++i) {
        p.srcIp="192.0.2."+QString::number(i);
        records<<p;
    }
    w->resetCapture();
    for (auto *b:w->findChildren<QPushButton*>())
        if (b->text()=="Topology") b->click();
    app.processEvents();
    assert(combo->count()==62);
    if (argc>3) assert(w->grab().save(argv[3]));
    delete w;
    qInfo("Panorama tests passed");
    return 0;
}
