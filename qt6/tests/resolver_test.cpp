#include "processresolver.h"
#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QDebug>
#include <QThread>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    for (auto loop : {QHostAddress::LocalHost, QHostAddress::LocalHostIPv6}) {
        QTcpServer server;
        QTcpSocket client;
        QUdpSocket udp;
        if (!server.listen(loop) || !udp.bind(loop, 0))
            return 1;
        client.connectToHost(loop, server.serverPort());
        if (!client.waitForConnected() || !server.waitForNewConnection(2000))
            return 2;
        ProcessResolver resolver;
        for (bool tcp : {true, false}) {
            PacketRecord r;
            r.srcIp = r.dstIp = QHostAddress(loop).toString();
            r.srcPort = tcp ? client.localPort() : udp.localPort();
            r.dstPort = server.serverPort();
            r.transport = tcp ? "TCP" : "UDP";
            QElapsedTimer timeout;
            timeout.start();
            do {
                resolver.resolve(r);
                if (!r.processId)
                    QThread::msleep(10);
            } while (!r.processId && timeout.elapsed() < 3000);
            qInfo() << r.srcIp << r.transport << r.processId << r.processPath;
            if (r.processId != app.applicationPid() || r.processName.isEmpty()
                || r.direction != PacketRecord::Local)
                return 3;
            PacketRecord unknown;
            unknown.transport = r.transport;
            unknown.srcIp = "192.0.2.1";
            unknown.dstIp = "192.0.2.2";
            unknown.srcPort = r.srcPort;
            resolver.resolve(unknown);
            if (unknown.processId || unknown.direction != PacketRecord::Unknown)
                return 4;
        }
    }
}
