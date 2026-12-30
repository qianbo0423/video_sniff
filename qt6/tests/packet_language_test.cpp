#include "packetmodel.h"
#include <QCoreApplication>
#include <QTranslator>
#include <cassert>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTranslator english;
    if (!english.load(":/i18n/sniff_en.qm")) return 1;
    PacketModel model;
    PacketRecord sent, received, local;
    sent.direction = PacketRecord::Outgoing;
    received.direction = PacketRecord::Incoming;
    local.direction = PacketRecord::Local;
    local.processName = "sniff.exe";
    model.appendBatch({sent,received,local});
    for (bool en : {false,true,false,true}) {
        if (en) app.installTranslator(&english);
        else app.removeTranslator(&english);
        auto cell = [&](int row, int column) { return model.index(row,column).data().toString(); };
        assert(model.headerData(PacketModel::ColProcess,Qt::Horizontal).toString()==(en?"Local Process":"本机进程"));
        assert(model.headerData(PacketModel::ColDirection,Qt::Horizontal).toString()==(en?"Direction":"方向"));
        assert(cell(0,PacketModel::ColDirection)==(en?"Sent":"发送"));
        assert(cell(1,PacketModel::ColDirection)==(en?"Received":"接收"));
        assert(cell(2,PacketModel::ColDirection)==(en?"Local":"本机"));
        assert(cell(0,PacketModel::ColProcess)==(en?"Unknown":"未知"));
        assert(cell(2,PacketModel::ColProcess)=="sniff.exe");
        assert(app.translate("Sniff","发送","AI action")==(en?"Send":"发送"));
    }
    qInfo("Packet translations passed");
}
