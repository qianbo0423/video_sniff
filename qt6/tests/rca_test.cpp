#include "rca/analyzer.h"
#include "rca/window.h"
#include <QApplication>
#include <QComboBox>
#include <QPushButton>
#include <QTreeWidget>
#include <QToolButton>
#include <QEventLoop>
#include <QTimer>
#include <QtEndian>
#include <cassert>

static PacketRecord frame(int ms, bool response, int flags, QByteArray body = {})
{
    const bool tcp = flags >= 0;
    PacketRecord p;
    p.transport = tcp ? "TCP" : "UDP";
    p.proto = tcp ? "HTTP" : "DNS";
    p.srcIp = "192.0.2.1";
    p.dstIp = "192.0.2.2";
    p.srcPort = 40000;
    p.dstPort = tcp ? 80 : 53;
    if (response) {
        std::swap(p.srcIp,p.dstIp);
        std::swap(p.srcPort,p.dstPort);
    }
    p.timestamp = QDateTime::fromMSecsSinceEpoch(ms);
    p.raw = QByteArray(tcp ? 54 : 42,0) + body;
    auto put = [&](int pos, quint16 v){ qToBigEndian(v,p.raw.data()+pos); };
    put(12,0x0800);
    p.raw[14] = 0x45;
    put(16,p.raw.size()-14);
    p.raw[23] = tcp ? 6 : 17;
    put(34,p.srcPort);
    put(36,p.dstPort);
    if (tcp) {
        p.raw[46] = 0x50;
        p.raw[47] = flags;
        put(44,1);
        put(48,128);
    } else put(38,8+body.size());
    return p;
}

int main(int argc, char **argv)
{
    QApplication app(argc,argv);
    rca::RtpStream quality;
    RtpPacketData sample;
    sample.codec="H264"; sample.pt=96; sample.seq=65534; sample.timestamp=0xfffffff0;
    quality.observe(sample,0);
    sample.seq++; quality.observe(sample,1);
    sample.seq=1; sample.timestamp+=3600;
    quality.observe(sample,40);
    assert(quality.fps()==25 && quality.jitter>0 && quality.missing==1 && quality.expected==4);
    sample.seq=0; quality.observe(sample,42); quality.observe(sample,43);
    assert(!quality.missing && quality.reordered==1 && quality.duplicates==1);
    rca::Analyzer a;
    a.append(frame(0,false,2));
    a.append(frame(300,true,18));
    assert(a.count()==1 && a.recent().back().previous==0);
    auto zero = frame(305,false,16);
    zero.raw[49]=0;
    a.append(zero);
    a.append(frame(310,true,4));
    assert(a.count()==3);
    a.append(frame(400,false,16,"GET / HTTP/1.1\r\n"));
    a.append(frame(1400,true,16,"HTTP/1.1 503 Service Unavailable\r\n"));
    assert(a.count()==5 && a.recent().back().previous==4);
    auto r = frame(1500,false,-1);
    r.rtp.valid=true;
    for (int seq : {65535,0,2,1,3}) {
        r.rtp.seq=seq;
        a.append(r);
    }
    assert(a.count()==6);
    auto truncated = zero;
    truncated.raw.truncate(45);
    a.append(truncated);
    assert(a.count()==6);
    for (int i=0;i<510;++i) a.append(zero);
    assert(a.recent().size()==500 && a.count()==516);

    rca::Analyzer traffic;
    const QByteArray get = "GET / HTTP/1.1\r\n";
    auto request = frame(100,false,16,get);
    auto ack = frame(155,true,16);
    qToBigEndian(quint32(get.size()),ack.raw.data()+42);
    traffic.append(request);
    traffic.append(ack);
    assert(traffic.rttCount()==1 && traffic.rtt().back()==55);
    traffic.append(frame(200,false,2));
    traffic.append(frame(300,false,16,get));
    traffic.append(frame(500,false,16,get));
    assert(traffic.retransmissions()==1 && traffic.recent().back().previous==3);
    ack.timestamp = QDateTime::fromMSecsSinceEpoch(550);
    traffic.append(ack);
    assert(traffic.rttCount()==1);
    traffic.append(frame(1350,true,16,"HTTP/1.1 200 OK\r\n"));
    assert(traffic.recent().back().related==4 && traffic.recent().back().previous==3);
    traffic.append(frame(1500,false,16,get));
    traffic.append(frame(2700,true,16,"HTTP/1.1 200 OK\r\n"));
    assert(traffic.recent().back().related==-1);
    r.rtp.codec="H264";
    traffic.append(r);
    r.rtp.seq++;
    r.timestamp = r.timestamp.addMSecs(510);
    traffic.append(r);
    assert(traffic.videoGaps()==1);
    r.rtp.codec="AAC";
    r.rtp.seq++;
    r.timestamp = r.timestamp.addMSecs(510);
    traffic.append(r);
    assert(traffic.videoGaps()==1);

    rca::Analyzer wrap;
    for (int i=0; i<125; ++i) {
        auto payload = frame(i*200,false,16,"abcd");
        auto reply = frame(i*200+i,true,16);
        const quint32 seq = 0xfffffffeu + 4u*i;
        qToBigEndian(seq,payload.raw.data()+38);
        qToBigEndian(seq+4u,reply.raw.data()+42);
        wrap.append(payload);
        wrap.append(reply);
        wrap.append(reply);
    }
    assert(wrap.rttCount()==125 && wrap.rtt().size()==120);
    assert(wrap.rtt().front()==5 && wrap.rtt().back()==124);
    rca::Analyzer isolated;
    isolated.append(request);
    auto other = frame(200,false,16,get);
    other.srcIp="192.0.2.3";
    isolated.append(other);
    assert(isolated.retransmissions()==0);
    other.timestamp=other.timestamp.addMSecs(150);
    isolated.append(other);
    isolated.append(frame(1400,true,16,"HTTP/1.1 503 Service Unavailable\r\n"));
    assert(isolated.retransmissions()==1 && isolated.recent().back().related==-1);

    QVector<PacketRecord> records{frame(10,false,-1,QByteArray::fromHex("112201000001000000000000")),
                                  frame(250,true,-1,QByteArray::fromHex("112281800001000000000000"))};
    int row=-1;
    auto *w = rca::showWindow(records,[&](int i){row=i;});
    auto *list = w->findChild<QTreeWidget*>();
    assert(list->topLevelItemCount()==1);
    auto buttons = w->findChildren<QPushButton*>();
    buttons.first()->click();
    assert(row==0);
    buttons.last()->click();
    assert(row==1);
    auto *filter=w->findChild<QComboBox*>();
    filter->setCurrentIndex(1);
    assert(!list->topLevelItemCount());
    filter->setCurrentIndex(0);
    assert(list->topLevelItemCount()==1);
    records.clear();
    w->resetCapture();
    assert(!list->topLevelItemCount() && !buttons.last()->isEnabled());
    records = {request,frame(300,false,16,get),frame(1250,true,16,"HTTP/1.1 200 OK\r\n")};
    w->resetCapture();
    assert(list->topLevelItemCount()==2);
    row=-1;
    for (auto *button : buttons)
        if (button->text().contains("TCP")) {
            button->click();
        }
    assert(row==1);
    auto dataAt=[](int ms,quint32 seq) {
        auto p=frame(ms,false,16,"abcd");
        qToBigEndian(seq,p.raw.data()+38);
        return p;
    };
    rca::Analyzer gaps;
    gaps.append(dataAt(0,100));
    gaps.append(dataAt(1,108));
    gaps.append(dataAt(2,104));
    assert(gaps.count()==2 && gaps.recent().back().previous==1);
    records={frame(0,false,2),frame(200,false,2),frame(400,false,2),frame(600,false,2),
             dataAt(700,100),dataAt(710,104)};
    for (int i=0;i<4;++i) {
        auto reply=frame(720+i,true,16);
        qToBigEndian(quint32(100),reply.raw.data()+42);
        records<<reply;
    }
    records<<dataAt(740,100);
    for (int i=0;i<records.size();++i) records[i].index=i+1;
    w->resetCapture();
    assert(list->topLevelItemCount()==3);
    assert(list->topLevelItem(1)->childCount()==3 && list->topLevelItem(2)->childCount()==3);
    for (auto *button:buttons) if (button->text().contains("TCP")) button->click();
    assert(row==9);
    list->topLevelItem(1)->setExpanded(true);
    list->setCurrentItem(list->topLevelItem(1)->child(2));
    buttons.last()->click();
    assert(row==7);
    list->setCurrentItem(list->topLevelItem(0));
    if (argc>1) { app.processEvents(); w->grab().save(argv[1]); }
    records.clear();
    filter->setCurrentIndex(4);
    w->resetCapture();
    auto *streams=w->findChild<QComboBox*>("rtpStreams");
    assert(streams && !streams->count());
    r.rtp.codec="H264";
    r.srcPort=5010; r.dstPort=5012;
    r.rtp.ssrc=12345;
    r.rtp.pt=96;
    for (int i=0;i<100;++i) {
        r.index=i+1; r.rtp.timestamp=(i/4)*3600; r.rtp.payload=QByteArray(1200,0);
        r.rtp.seq=1000+i+(i>=60);
        r.timestamp=r.timestamp.addMSecs(10);
        records<<r;
    }
    r.rtp.ssrc=67890;
    records<<r;
    QEventLoop loop;
    QTimer::singleShot(380,&loop,&QEventLoop::quit);
    loop.exec();
    assert(streams->count()==2 && list->topLevelItemCount()==1);
    auto *packets=w->findChild<QTreeWidget*>("rtpPackets");
    assert(packets->topLevelItemCount()==100);
    packets->itemDoubleClicked(packets->topLevelItem(3),0);
    assert(row==96);
    auto *latest=w->findChild<QToolButton*>();
    latest->click();
    assert(row==99);
    streams->setCurrentIndex(1);
    latest->click();
    assert(row==100 && packets->topLevelItemCount()==1);
    streams->setCurrentIndex(0);
    assert(packets->topLevelItemCount()==100);
    if (argc>1) w->grab().save("rtp.png");
    records.clear();
    w->resetCapture();
    assert(!streams->count());
    delete w;
    qInfo("RCA tests passed");
}
