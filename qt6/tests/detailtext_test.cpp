#include "detailtext.h"
#include "packetcore.h"
#include <QTranslator>
#include <QRegularExpression>
#include <cassert>
int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    QTranslator translator;
    assert(!detailtext::english());
    assert(translator.load(":/i18n/sniff_en.qm"));
    app.installTranslator(&translator);
    assert(detailtext::english());
    ParseState state;
    state.mediaPayloadTypes.insert(96);
    PktCount stats{};
    auto bytes=QByteArray::fromHex("020000004500003000000000401100007f0000017f0000011b3af054001c00008060000100000010000012340102030405060708");
    PacketRecord p;
    for (int i=0;i<5;++i) {
        bytes[35]=i+1;
        p=PacketRecord{};
        parseLinkFrame(reinterpret_cast<const unsigned char*>(bytes.constData()),bytes.size(),bytes.size(),
                       LinkNull,i,QDateTime::currentDateTime(),p,stats,&state);
    }
    assert(p.rtp.valid);
    for (const auto &g:p.details) {
        for (auto line:QStringList{g.title}+g.lines) {
            const auto translated=detailtext::header(line);
            qInfo().noquote()<<translated;
            assert(!translated.contains(QRegularExpression("[一-龥]")));
        }
    }
    assert(detailtext::header("原因: 是")=="Reason: 是");
    const QString input="只抓rtp包（列表筛选，文件保存候选流量）";
    assert(detailtext::filterSummary(input)=="只抓rtp包 (display filter, saves candidate traffic)");
    app.removeTranslator(&translator);
    assert(!detailtext::english() && detailtext::filterSummary(input)==input);
}
