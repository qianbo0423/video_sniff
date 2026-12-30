#include "forensics/window.h"
#include "forensics/recorder.h"
#include "pcapdyn.h"
#include "pcapio.h"
#include <QApplication>
#include <QTemporaryDir>
#include <QTimer>
#include <QDialog>
#include <QTreeWidget>
#include <QStandardPaths>
#include <QPushButton>
#include <cstdio>
#include <QUuid>
#include <atomic>

using namespace forensic;
#ifdef Q_OS_WIN
// Feed the production capture loop deterministic frames without opening a NIC.
namespace {
QByteArray sample;
pcap_pkthdr header{};
std::atomic<int> reads{0};
void mockAdapter()
{
    dynpcap::p_open_live = [](const char *,int,int,int,char *) { return reinterpret_cast<pcap_t *>(&header); };
    dynpcap::p_setnonblock = [](pcap_t *,int,char *) { return 0; };
    dynpcap::p_datalink = [](pcap_t *) { return LinkEthernet; };
    dynpcap::p_stats = [](pcap_t *,pcap_stat *s) { s->ps_drop=3; return 0; };
    dynpcap::p_close = [](pcap_t *) {};
    dynpcap::p_next_ex = [](pcap_t *,pcap_pkthdr **hdr,const u_char **data) {
        if (++reads > 3) return 0;
        header.len = header.caplen = sample.size();
        header.ts.tv_sec = QDateTime::currentSecsSinceEpoch();
        *hdr = &header;
        *data = reinterpret_cast<const u_char *>(sample.constData());
        return 1;
    };
}
}
#endif
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d\n",__LINE__); return 1; } } while(false)

int main(int argc,char **argv)
{
    QApplication app(argc,argv);
    QStandardPaths::setTestModeEnabled(true);
    QCoreApplication::setApplicationName(QUuid::createUuid().toString(QUuid::Id128));
    QTemporaryDir root;
    CHECK(root.isValid());
    const auto now = QDateTime::currentMSecsSinceEpoch();
    const auto frame = QByteArray::fromHex("00112233445566778899aabb0800"
        "4500001c0000000040110000c0000201c0000202c001003500080000");
    auto reply = frame;
    reply.replace(26,8,QByteArray::fromHex("c0000202c0000201"));
    reply.replace(34,4,QByteArray::fromHex("0035c001"));
    auto send = [&](Archive &a, qint64 ms, const QByteArray &raw) {
        a.append(ms*1000+321,raw.size(),reinterpret_cast<const uchar *>(raw.constData()),raw.size());
    };
    try {
        Archive archive;
        archive.open(root.filePath("store"));
        CHECK(archive.recover().isEmpty());
        archive.start({150,300,5,7},"test",LinkEthernet);
        send(archive,now,frame);
        send(archive,now+1,reply);
        CHECK(archive.search({}).isEmpty());
        send(archive,now+2,frame);
        CHECK(archive.sealed == 1);
        auto rows = archive.search({});
        CHECK(rows.size()==1 && rows.first().flow.packets==2);
        const auto first = rows.first().file;
        CHECK(rows.first().flow.sent==42 && rows.first().flow.received==42);
        CHECK(archive.usage()==140);
        const auto file = archive.verify(first);
        QFile input(file);
        CHECK(input.open(QIODevice::ReadOnly));
        const auto bytes = input.readAll();
        CHECK(bytes.mid(40,42)==frame && bytes.mid(98,42)==reply);
        input.close();
        archive.exportFile(first,root.filePath("export.pcap"));
        QVector<PacketRecord> loaded;
        PktCount stats;
        QString error;
        CHECK(loadPcapFile(root.filePath("export.pcap"),loaded,stats,nullptr,&error));
        CHECK(error.isEmpty() && loaded.size()==2 && loaded[1].raw==reply);
        CHECK(loaded[0].timestamp.toMSecsSinceEpoch()==now);
        Filter f{now,now+2,"192.0.2.2","UDP",53};
        CHECK(archive.search(f).size()==1);
        f.port = 80;
        CHECK(archive.search(f).isEmpty());
        archive.protect(first,true);
        archive.seal();
        CHECK(archive.usage()==222);
        send(archive,now+3,frame);
        archive.seal();
        CHECK(archive.search({}).size()==2 && QFile::exists(file));
        auto second = archive.search({}).first().file;
        archive.protect(second,true);
        bool refused=false;
        try { send(archive,now+4,frame); } catch (const QString &) { refused=true; }
        CHECK(refused && archive.usage()==222 && QFile::exists(file));
        archive.protect(second,false);
        archive.protect(first,false);
        CHECK(input.open(QIODevice::Append));
        input.write("x");
        input.close();
        bool rejected=false;
        try { archive.verify(first); } catch (const QString &) { rejected=true; }
        CHECK(rejected && !archive.history().isEmpty());

        {
            Archive writer;
            writer.open(root.filePath("recovery"));
            writer.start({1000,5000,2,7},"test",LinkEthernet);
            send(writer,now,frame);
            send(writer,now+2000,frame);
            CHECK(writer.sealed==1);
        }
        Archive reader;
        reader.open(root.filePath("recovery"));
        CHECK(reader.recover().isEmpty());
        CHECK(reader.search({}).size()==2 && reader.search({}).first().locked);
        CHECK(reader.recover().isEmpty());
        CHECK(!reader.verify(reader.search({}).first().file).isEmpty());
        const auto broken = root.filePath("recovery/00000000000000000000000000000000.pcap.part");
        QFile partial(broken);
        CHECK(partial.open(QIODevice::WriteOnly));
        partial.write(bytes.chopped(1));
        partial.close();
        CHECK(reader.recover().size()==1 && partial.size()==139);

        QWidget main;
        main.show();
        Selection choice;
        auto navigate = [&](Selection value){ choice = value; };
        auto *window = showWindow(&main,{},{},navigate);
        CHECK(window && window->isVisible() && main.isEnabled() && !QApplication::activeModalWidget());
        auto *start = window->findChild<QPushButton *>("startBtn");
        CHECK(start && !start->isEnabled());
        window->updateDevice("test","Test adapter");
        CHECK(start->isEnabled());
        window->close();
        QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
        const auto store = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/Forensics";
        {
            Archive fixture;
            fixture.open(store);
            fixture.start({1000,5000,2,7},"test",LinkEthernet);
            send(fixture,now,frame);
            fixture.finish();
        }
        window = showWindow(&main,{},{},navigate);
        CHECK(window);
        auto *table = window->findChild<QTreeWidget *>();
        CHECK(table && table->topLevelItemCount()==1);
        auto *item = table->topLevelItem(0);
        table->setCurrentItem(item);
        table->itemActivated(item,0);
        CHECK(window->isVisible() && main.isVisible());
        window->close();
        QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
        CHECK(!choice.path.isEmpty() && choice.flow.proto=="UDP" && choice.flow.pb==53);
#ifdef Q_OS_WIN
        sample = frame;
        mockAdapter();
        Recorder recorder;
        recorder.device = "test";
        recorder.root = root.filePath("worker");
        recorder.policy = {150,1000,60,7};
        qint64 count = 0, drops = 0;
        QObject::connect(&recorder,&Recorder::progress,[&](qint64 n,qint64,int,qint64 d) {
            count = n;
            drops = d;
        });
        recorder.start();
        for (int i=0; i<500 && reads.load()<4; ++i) QThread::msleep(5);
        recorder.requestInterruption();
        recorder.wait();
        CHECK(recorder.error.isEmpty() && count==3 && drops==3);
        Archive recorded;
        recorded.open(recorder.root);
        CHECK(recorded.search({}).size()==2 && recorded.usage()==222);
#endif
    } catch (const QString &message) {
        fprintf(stderr,"%s\n",qPrintable(message));
        return 2;
    }
    puts("Archive checks passed");
    return 0;
}
