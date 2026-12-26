#include "protocols.h"
#include <QXmlStreamReader>

namespace proto {
bool parseSoap(const QByteArray &raw, PacketRecord &r, PktCount &stats)
{
    if (raw.size()<12 || !raw.left(16384).contains("Envelope")) return false;
    int offset = raw.indexOf('<');
    if (offset<0) return false;
    QXmlStreamReader xml(raw.mid(offset,65536));
    xml.setEntityExpansionLimit(256);
    if (!xml.readNextStartElement() || xml.name()!=QLatin1String("Envelope")) return false;
    const QString ns=xml.namespaceUri().toString();
    const bool v12=ns=="http://www.w3.org/2003/05/soap-envelope";
    if (!v12 && ns!="http://schemas.xmlsoap.org/soap/envelope/") return false;
    QString op, uri;
    while (xml.readNextStartElement()) {
        if (xml.name()==QLatin1String("Body") && xml.namespaceUri()==ns) {
            if (xml.readNextStartElement()) {
                op=xml.name().toString();
                uri=xml.namespaceUri().toString();
            }
            break;
        }
        xml.skipCurrentElement();
    }
    r.soap=true;
    r.upnp |= uri.contains("schemas-upnp-org",Qt::CaseInsensitive)
              || uri.contains("upnp.org",Qt::CaseInsensitive);
    ++stats.n_soap;
    r.discovery = uri.contains("/discovery") || uri.contains("/ws-discovery");
    DetailGroup group;
    group.title=v12 ? "SOAP 1.2" : "SOAP 1.1";
    group.protocol="SOAP";
    if (!op.isEmpty()) group.lines << QStringLiteral("操作: ")+op;
    if (!uri.isEmpty()) group.lines << QStringLiteral("命名空间: ")+uri;
    if (r.discovery) group.children.append(DetailGroup{"WS-Discovery",{op},"WS-Discovery"});
    if (r.proto=="DLNA" || r.proto=="ONVIF" || r.proto=="UPnP") {
        if (!r.details.isEmpty() && r.details.last().title=="SOAP XML")
            group.children.append(r.details.takeLast());
        if (!r.details.isEmpty()) r.details.last().children.append(group);
        else r.details.append(group);
    } else {
        r.proto=r.discovery ? "WS-Discovery" : "SOAP";
        r.info=group.title+" "+op;
        r.details.append(group);
    }
    return true;
}
}
