#pragma once
#include "packetcore.h"
#include "services/rtspsession.h"
#include "services/protocolcatalog.h"
#include <QStringList>

namespace nl {
struct Plan {
    catalog::Selector selector;
    RtspScope scope = RtspScope::None;
    bool displayOnly = false;
    QString bpf, error, summary, process, endpoint;
    QStringList include, exclude;
    bool matches(const PacketRecord &r) const;
    bool hasView() const { return selector.active() || displayOnly || !include.isEmpty() || !exclude.isEmpty() || !process.isEmpty() || !endpoint.isEmpty(); }
};
QStringList infer(const QString &text);
bool isNaturalLanguage(const QString &input);
Plan compile(QString input);
}
