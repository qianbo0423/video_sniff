#pragma once

#include <QVector>
#include <QString>

#include "packetcore.h"

// Read a .pcap/.pcapng/.cap file offline and parse every packet.
// `bpfFilter` is an optional BPF capture filter applied while reading
// (same syntax as the GUI filter box); packets not matching are skipped.
// Returns false and fills *errMsg when the file cannot be opened, the filter
// does not compile, or the link-layer type is unsupported. A read error
// mid-file returns true but fills *errMsg with the libpcap error text
// (packets read so far are kept).
bool loadPcapFile(const QString &path, QVector<PacketRecord> &records,
                  PktCount &stats, ParseState *state, QString *errMsg = nullptr,
                  const QString &bpfFilter = QString());
