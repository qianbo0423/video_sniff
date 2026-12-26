#include "services/mediasession.h"
#include "protocols.h"
#include "nlengine/nlengine.h"
#include "packetmodel.h"
#include "pcapdyn.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <cstdio>
#include <QTemporaryDir>
#define CHECK(x) do {if (!(x)) {fprintf(stderr,"FAIL line %d\n",__LINE__); ++errors;}} while(false)
int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    int errors=0;
    CHECK(!nl::isNaturalLanguage("tcp port 554"));
    CHECK(!nl::isNaturalLanguage("host 192.168.1.4"));
    CHECK(nl::isNaturalLanguage("抓视频"));
    CHECK(nl::infer("capture video").contains("video"));
    CHECK(nl::infer("capture rtsp").contains("rtsp"));
    const auto equivalent = [&](QString en, QString zh) {
        auto a=nl::compile(en), b=nl::compile(zh);
        if (!nl::isNaturalLanguage(en) || !a.error.isEmpty() || !b.error.isEmpty()
            || a.bpf!=b.bpf || a.include!=b.include || a.exclude!=b.exclude
            || a.scope!=b.scope || a.displayOnly!=b.displayOnly
            || a.selector.parent!=b.selector.parent || a.selector.child!=b.selector.child) {
            fprintf(stderr,"Mismatch %s: %s [%s] vs [%s]\n",qPrintable(en),
                    qPrintable(a.error),qPrintable(a.bpf),qPrintable(b.bpf));
            ++errors;
        }
    };
    equivalent("Capture video from camera 192.168.1.4","抓摄像头 192.168.1.4 的视频");
    equivalent("please show only https","只看HTTPS");
    equivalent("please capture rtsp audio","抓RTSP音频");
    equivalent("capture video","抓视频");
    equivalent("Show only HTTPS","只看HTTPS");
    equivalent("Capture RTSP","抓RTSP");
    equivalent("Show RTSP signaling","只看RTSP信令");
    equivalent("capture RTSP audio","抓RTSP音频");
    equivalent("capture ONVIF","抓ONVIF");
    equivalent("capture traffic on port 8080","抓端口 8080");
    equivalent("Exclude broadcast and multicast","排除广播和组播");
    equivalent("please capture UDP packets","抓UDP");
    equivalent("show TCP without UDP","只看TCP，排除UDP");
    equivalent("capture printer traffic","抓打印机的包");
    for (QString bad : {"capture video from camera","capture games","capture port 70000",
                        "capture video from 192.168.1.999","exclude unknown"})
        CHECK(!nl::compile(bad).error.isEmpty());
    if (!dynpcap::ensureLoaded()) return 2;
    auto dead=pcap_open_dead(DLT_EN10MB,65535);
    if (!dead) return 3;
    for (QString text: {"抓所有的视频包","抓打印机的包","抓DLNA的包","抓电视 192.168.0.25 的包","不要UDP","只看微信发送的数据","只看HTTPS","排除广播和组播","只看浏览器","抓192.168.0.109的视频包，不要广播","抓摄像头 192.168.1.4 的视频","只看TCP，排除UDP","抓端口 8080","只看foo.exe"}) {
        auto p=nl::compile(text);
        printf("%s => %s %s %s %s\n",qPrintable(text),qPrintable(p.bpf),qPrintable(p.include.join(",")),qPrintable(p.exclude.join(",")),qPrintable(p.error));
        CHECK(p.error.isEmpty());
        if(p.error.isEmpty()){
            bpf_program prog{};
            CHECK(pcap_compile(dead,&prog,p.bpf.toLatin1().data(),1,0xffffffffu)==0);
            pcap_freecode(&prog);
        }
    }
    pcap_close(dead);
    CHECK(catalog::children("RTSP").contains("SDP"));
    CHECK(catalog::related("RTSP").contains("RTP"));
    CHECK(catalog::related("RTSP").contains("RTCP"));
    const QByteArray body="v=0\r\ns=Test\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\nm=audio 0 RTP/AVP 97\r\na=rtpmap:97 MPEG4-GENERIC/48000/2\r\n";
    const auto headers="CSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: "+QByteArray::number(body.size())+"\r\n\r\n"+body;
    PacketRecord rtsp,sip,empty,report;
    PktCount totals;
    proto::parseRtsp("RTSP/1.0 200 OK\r\n"+headers,rtsp,totals);
    proto::parseSip("SIP/2.0 200 OK\r\n"+headers,sip,totals);
    proto::parseRtsp("DESCRIBE rtsp://example RTSP/1.0\r\nAccept: application/sdp\r\n\r\n",empty,totals);
    auto sdp=nl::compile("只看SDP");
    CHECK(sdp.error.isEmpty() && sdp.displayOnly && sdp.selector.active());
    CHECK(sdp.matches(rtsp) && sdp.matches(sip) && !sdp.matches(empty));
    CHECK(rtsp.details.size()==1 && rtsp.details[0].children.size()==1
          && rtsp.details[0].children[0].children.size()==2);
    auto rsdp=nl::compile("抓 RTSP 的 SDP");
    CHECK(rsdp.error.isEmpty() && !rsdp.displayOnly && rsdp.matches(rtsp) && !rsdp.matches(sip));
    auto ssdp=nl::compile("只看SIP的SDP");
    CHECK(ssdp.matches(sip) && !ssdp.matches(rtsp));
    CHECK(!nl::compile("只看HTTP的SDP").error.isEmpty());
    CHECK(nl::compile("抓SSDP").selector.active());
    CHECK(nl::compile("抓SSDP").bpf.contains("1900"));
    QByteArray compound=QByteArray::fromHex("80c80006")+QByteArray(24,0)+QByteArray::fromHex("80c9000100000001");
    CHECK(proto::tryParseRtcp(reinterpret_cast<const unsigned char*>(compound.constData()),compound.size(),report,totals));
    CHECK(nl::compile("只看RTCP SR").matches(report));
    CHECK(nl::compile("只看RTCP RR").matches(report));
    CHECK(!nl::compile("只看RTCP BYE").matches(report));
    CHECK(!nl::compile("只看RTCP SR").matches(rtsp));
    auto session=nl::compile("抓rtsp");
    CHECK(session.scope==RtspScope::Session && !session.displayOnly && session.include.isEmpty());
    CHECK(nl::compile("只看RTSP信令").scope==RtspScope::Signaling);
    CHECK(nl::compile("只看RTSP信令").displayOnly);
    CHECK(nl::compile("抓RTSP视频").scope==RtspScope::Video);
    CHECK(nl::compile("抓RTSP音频").scope==RtspScope::Audio);
    printf("model=%s\n",qPrintable(nl::infer("抓rtsp").join(",")));
    RtspSession tracker;
    PacketRecord ctrl;
    ctrl.srcIp="192.0.2.1"; ctrl.dstIp="192.0.2.2";
    ctrl.srcPort=50001; ctrl.dstPort=9876; ctrl.transport="TCP";
    auto match=[&](QByteArray data){return tracker.matches(ctrl,data,RtspScope::Session);};
    CHECK(match("SETUP rtsp://example/track RTSP/1.0\r\nCSeq: 1\r\nTransport: RTP/AVP/TCP;interleaved=2-3\r\n\r\n"));
    std::swap(ctrl.srcIp,ctrl.dstIp); std::swap(ctrl.srcPort,ctrl.dstPort);
    CHECK(match("RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: abc\r\nTransport: RTP/AVP/TCP;interleaved=2-3\r\n\r\n"));
    CHECK(match(QByteArray::fromHex("2402000c806000010000000100000001")));
    CHECK(match(QByteArray::fromHex("2403000880c9000100000001")));
    CHECK(!match(QByteArray::fromHex("2404000c806000010000000100000001")));
    CHECK(!match("HTTP/1.1 200 OK\r\n\r\n"));
    CHECK(match("SETUP rtsp://example/track RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP;client_port=5000-5001\r\n\r\n"));
    std::swap(ctrl.srcIp,ctrl.dstIp); std::swap(ctrl.srcPort,ctrl.dstPort);
    CHECK(match("RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: abc\r\nTransport: RTP/AVP;client_port=5000-5001;server_port=7000-7001\r\n\r\n"));
    PacketRecord udp=ctrl;
    udp.transport="UDP"; udp.proto="RTP"; udp.srcPort=7000; udp.dstPort=5000;
    CHECK(tracker.matches(udp,{},RtspScope::Session));
    udp.srcPort=9000;
    CHECK(!tracker.matches(udp,{},RtspScope::Session));
    udp.srcPort=7001; udp.dstPort=5001; udp.proto="RTCP";
    CHECK(tracker.matches(udp,{},RtspScope::Session));
    CHECK(match("TEARDOWN rtsp://example RTSP/1.0\r\nSession: abc\r\nCSeq: 3\r\n\r\n"));
    CHECK(!tracker.matches(udp,{},RtspScope::Session));
    const auto gbPlan = nl::compile("抓GB28181");
    CHECK(gbPlan.error.isEmpty() && gbPlan.selector.parent=="GB28181" && !gbPlan.displayOnly);
    CHECK(nl::compile("只看国标的PS").displayOnly);
    CHECK(nl::compile("抓 RTP 的 H.264").selector.child=="H264");
    CHECK(nl::compile("只看HEVC").selector.child=="H265");
    CHECK(nl::compile("只看AAC").selector.child=="AAC");
    MediaSession engine;
    ParseState flow;
    auto signaling = [&](QByteArray id, QByteArray first, QByteArray body, QByteArray method="INVITE") {
        PacketRecord r;
        r.transport="UDP";
        flow.sipPayload=first+"\r\nCall-ID: "+id+"\r\nCSeq: 1 "+method+
            "\r\nContent-Type: application/sdp\r\n\r\n"+body;
        PktCount c;
        proto::parseSip(flow.sipPayload,r,c);
        return engine.inspect(r,flow,RtspScope::None,gbPlan.selector);
    };
    const QByteArray offer="v=0\r\nc=IN IP4 192.0.2.10\r\nm=video 6000 RTP/AVP 96\r\na=rtpmap:96 PS/90000\r\ny=0000000123\r\n";
    const QByteArray answer="v=0\r\nc=IN IP4 192.0.2.11\r\nm=video 8000 RTP/AVP 96\r\na=rtpmap:96 PS/90000\r\ny=0000000123\r\n";
    CHECK(signaling("gb","INVITE sip:test SIP/2.0",offer));
    CHECK(signaling("gb","SIP/2.0 200 OK",answer));
    CHECK(!signaling("normal","INVITE sip:test SIP/2.0",QByteArray(offer).replace("6000","6100").replace("PS/","H264/").replace("y=0000000123","")));
    CHECK(!signaling("normal","SIP/2.0 200 OK",QByteArray(answer).replace("8000","8100").replace("PS/","H264/").replace("y=0000000123","")));
    auto packet = [&](int offset,quint32 ssrc,bool control=false) {
        PacketRecord r;
        r.transport="UDP"; r.srcIp="192.0.2.11"; r.dstIp="192.0.2.10";
        r.srcPort=8000+offset+control; r.dstPort=6000+offset+control;
        r.proto=control?"RTCP":"RTP"; r.rtp.pt=96; r.rtp.ssrc=ssrc; r.rtp.valid=!control;
        engine.inspect(r,flow);
        return r;
    };
    CHECK(gbPlan.matches(packet(0,123)));
    CHECK(gbPlan.matches(packet(0,123,true)));
    CHECK(!gbPlan.matches(packet(0,999)));
    CHECK(!gbPlan.matches(packet(100,123)));
    CHECK(nl::compile("抓国标PS").matches(packet(0,123)));
    CHECK(nl::compile("抓H264").matches(packet(100,123)));
    CHECK(!nl::compile("抓H264").matches(packet(0,123)));
    CHECK(nl::compile("抓GB28181的RTP").matches(packet(0,123)));
    CHECK(!nl::compile("抓GB28181的RTP").matches(packet(0,123,true)));
    CHECK(nl::compile("只看国标RTCP").matches(packet(0,123,true)));
    CHECK(nl::compile("抓GB28181的SDP").selector.child=="SDP");
    CHECK(!nl::compile("抓GB28181信令").matches(packet(0,123)));
    CHECK(!signaling("hevc","INVITE sip:test SIP/2.0",QByteArray(offer).replace("6000","6200").replace("PS/","HEVC/").replace("y=0000000123","")));
    CHECK(!signaling("hevc","SIP/2.0 200 OK",QByteArray(answer).replace("8000","8200").replace("PS/","HEVC/").replace("y=0000000123","")));
    CHECK(nl::compile("抓H.265").matches(packet(200,123)));
    CHECK(!nl::compile("抓H264").matches(packet(200,123)));
    CHECK(signaling("gb","BYE sip:test SIP/2.0",{},"BYE"));
    CHECK(!gbPlan.matches(packet(0,123)));
    {
        PktCount counters;
        const QByteArray xml="<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><m:Get xmlns:m=\"urn:example\"/></s:Body></s:Envelope>";
        const QByteArray http="POST /control HTTP/1.1\r\nContent-Type: application/soap+xml\r\n\r\n";
        auto decode = [&](const QByteArray &payload, bool udp=false) {
            QByteArray frame(udp?42:54,0);
            frame[12]=8;frame[14]=0x45;frame[23]=udp?17:6;
            int len=frame.size()+payload.size()-14;
            frame[16]=char(len>>8);frame[17]=char(len);
            frame[34]=0x21;frame[35]=0x11;
            if (udp) {frame[36]=14;frame[37]=118;frame[38]=char((len-20)>>8);frame[39]=char(len-20);}
            else {frame[37]=80;frame[46]=0x50;}
            frame+=payload;
            PacketRecord r;
            parseFrame(reinterpret_cast<const unsigned char*>(frame.constData()),frame.size(),frame.size(),1,{},r,counters);
            return r;
        };
        auto generic=decode(http+xml);
        auto onvif=decode(http+QByteArray(xml).replace("urn:example","http://www.onvif.org/ver10/device/wsdl"));
        auto dlna=decode(http+QByteArray(xml).replace("urn:example","urn:schemas-upnp-org:service:AVTransport:1"));
        auto discovery=decode(QByteArray(xml).replace("urn:example","http://schemas.xmlsoap.org/ws/2005/04/discovery"),true);
        auto ssdpPacket=decode("M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n",true);
        CHECK(generic.proto=="SOAP" && generic.soap);
        CHECK(!nl::compile("抓ONVIF").matches(generic));
        CHECK(nl::compile("抓ONVIF的SOAP").matches(onvif));
        CHECK(nl::compile("只看 SOAP").matches(dlna));
        CHECK(nl::compile("抓DLNA的SOAP").matches(dlna));
        CHECK(!nl::compile("抓DLNA的SOAP").matches(ssdpPacket));
        CHECK(nl::compile("抓DLNA").matches(ssdpPacket));
        CHECK(nl::compile("只看WS-Discovery").matches(discovery));
        CHECK(!nl::compile("抓ONVIF").matches(discovery));
        CHECK(!nl::compile("抓SOAP").matches(decode(http+"<Envelope/>")));
        CHECK(counters.n_soap==4 && counters.n_onvif==1 && counters.n_dlna==2);
        auto gateway=decode(http+QByteArray(xml).replace("urn:example","urn:schemas-upnp-org:service:WANIPConnection:1"));
        CHECK(!nl::compile("抓DLNA").matches(gateway));
        CHECK(nl::compile("抓UPnP的SOAP").matches(gateway));
        CHECK(nl::compile("抓ONVIF发现").matches(decode(QByteArray(xml)
            .replace("urn:example","http://schemas.xmlsoap.org/ws/2005/04/discovery")
            .replace("<m:Get","<m:Probe xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\""),true)));
        CHECK(!nl::compile("抓ONVIF的RTP").error.isEmpty());
        CHECK(nl::compile("只看Miracast").displayOnly);
        CHECK(!nl::compile("抓Miracast").displayOnly);
        MediaSession wfd;
        ParseState parse;
        auto wireless = [&](QByteArray message,bool response=false) {
            PacketRecord r;
            r.proto="RTSP";r.transport="TCP";r.srcIp="192.0.2.5";r.dstIp="192.0.2.6";
            r.srcPort=30000;r.dstPort=7236;
            if (response) {std::swap(r.srcIp,r.dstIp);std::swap(r.srcPort,r.dstPort);}
            parse.tcpPayload=message;
            wfd.inspect(r,parse);
            return r;
        };
        auto cast=nl::compile("抓Miracast");
        CHECK(!cast.matches(wireless("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")));
        CHECK(cast.matches(wireless("OPTIONS * RTSP/1.0\r\nCSeq: 2\r\nRequire: org.wfa.wfd1.0\r\n\r\n")));
        CHECK(cast.matches(wireless("SETUP rtsp://example/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/UDP;unicast;client_port=6000-6001\r\n\r\n")));
        CHECK(cast.matches(wireless("RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: abc\r\nTransport: RTP/AVP/UDP;unicast;client_port=6000-6001;server_port=8000-8001\r\n\r\n",true)));
        PacketRecord stream;
        stream.srcIp="192.0.2.6";stream.dstIp="192.0.2.5";stream.srcPort=8000;stream.dstPort=6000;
        stream.transport="UDP";stream.proto="RTP";
        wfd.inspect(stream,parse);
        CHECK(cast.matches(stream) && nl::compile("抓无线投屏").matches(stream));
        CHECK(nl::compile("抓Miracast的RTP").matches(stream));
        CHECK(!nl::compile("只看Miracast信令").matches(stream));
        stream.service.clear();stream.srcPort=8010;
        wfd.inspect(stream,parse);
        CHECK(!cast.matches(stream));
    }
    for(int f=1;f<argc;++f) {
        char err[PCAP_ERRBUF_SIZE]{};
        auto in=pcap_open_offline(argv[f],err);
        if(!in) return 4;
        QTemporaryDir temp;
        if (!temp.isValid()) return 5;
        const auto output = temp.filePath("session.pcap").toLocal8Bit();
        auto writer = pcap_dump_open(in,output.constData());
        if (!writer) return 6;
        ParseState state;
        PktCount stats;
        MediaSession replay;
        QMap<QString,int> codecs;
        pcap_pkthdr *h=nullptr;
        const u_char *data=nullptr;
        int total=0, sdpCount=0;
        while(pcap_next_ex(in,&h,&data)==1) {
            ++total;
            PacketRecord rec;
            auto next=stats;
            parseLinkFrame(data,h->len,h->caplen,pcap_datalink(in),stats.n_sum+1,
                QDateTime::fromSecsSinceEpoch(h->ts.tv_sec),rec,next,&state);
            bool kept = replay.inspect(rec,state,session.scope);
            if (kept && rec.rtp.valid) ++codecs[rec.rtp.codec];
            if (rsdp.selector.matches(rec)) { ++sdpCount; CHECK(kept); }
            if(kept) {
                stats=next;
                pcap_dump(reinterpret_cast<u_char*>(writer),h,data);
            }
        }
        for(auto it=codecs.cbegin();it!=codecs.cend();++it) printf("%s=%d ",qPrintable(it.key()),it.value());
        printf("sdp=%d ",sdpCount);
        printf("input=%d kept=%llu rtsp=%llu rtp=%llu rtcp=%llu https=%llu\n",
               total,stats.n_sum,stats.n_rtsp,stats.n_rtp,stats.n_rtcp,stats.n_https);
        pcap_dump_close(writer);
        auto saved=pcap_open_offline(output.constData(),err);
        if(!saved) return 7;
        quint64 count=0;
        while(pcap_next_ex(saved,&h,&data)==1) ++count;
        pcap_close(saved);
        CHECK(count==stats.n_sum);
        CHECK(!stats.n_https);
        pcap_close(in);
    }
    for(QString text:{"电视的包","抓摄像头的视频","随便说两句","抓游戏和视频","抓电视的视频","192.168.1.999的视频","抓端口70000","抓视频，不要音频"})
        CHECK(!nl::compile(text).error.isEmpty());
    CHECK(nl::compile("不要UDP只看TCP").bpf == "(tcp) and not (udp)");
    CHECK(nl::compile("不要UDP").bpf.contains("not (udp)"));
    CHECK(nl::compile("抓打印机的包").bpf.contains("9100"));
    CHECK(nl::compile("排除广播和组播").bpf.contains("multicast"));
    PacketModel m;
    PacketRecord a,b;
    a.proto="RTP"; b.proto="DLNA";
    m.setPlan(nl::compile("抓所有的视频包"));
    m.appendBatch({a,b});
    CHECK(m.rowCount()==1 && m.recordAt(0)->proto=="RTP");
    m.setPlan(nl::compile("抓DLNA的包"));
    CHECK(m.rowCount()==1 && m.recordAt(0)->proto=="DLNA");
    m.setSessionFilter("TCP|a|b","control");
    m.setExcludeFilter(PacketModel::FilterUdp);
    m.showCategory(PacketModel::FilterRtp);
    CHECK(!m.hasSessionFilter() && !m.plan().hasView() && m.excludeFilter()==PacketModel::FilterAll);
    CHECK(m.rowCount()==1 && m.recordAt(0)->proto=="RTP");
    m.showCategory(PacketModel::FilterAll);
    CHECK(m.rowCount()==2);
    a.processName="WeChat.exe";a.direction=PacketRecord::Outgoing;
    auto plan=nl::compile("只看微信发送的数据");
    CHECK(plan.matches(a) && !plan.matches(b));
    a.direction=PacketRecord::Incoming;
    CHECK(!plan.matches(a));
    QElapsedTimer timer;timer.start();
    for(int i=0;i<100;++i) nl::compile("抓192.168.0.109的视频包，不要广播");
    printf("mean %.3f ms, errors %d\n",timer.nsecsElapsed()/1e8,errors);
    return errors;
}
