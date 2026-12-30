#pragma once
#include "packetcore.h"
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QSqlDatabase>
#include <limits>

namespace forensic {
struct Policy {
    qint64 chunk = 32LL << 20;
    qint64 quota = 4LL << 30;
    int seconds = 300;
    int days = 7;
};

struct Flow {
    QString a, b, proto;
    int pa = 0, pb = 0;
    qint64 first = 0, last = 0, packets = 0, sent = 0, received = 0;
};

struct Result {
    Flow flow;
    QString file, digest, device;
    bool locked = false;
};

struct Filter {
    qint64 from = 0, until = std::numeric_limits<qint64>::max();
    QString ip, protocol;
    int port = -1;
    int offset = 0;
};

// One connection per thread. Failures throw QString at the UI/worker boundary.
class Archive {
public:
    Archive() = default;
    ~Archive();
    Q_DISABLE_COPY(Archive)
    void open(const QString &root);
    QStringList recover();
    QVector<Result> search(const Filter &filter) const;
    qint64 usage() const;
    void protect(const QString &file, bool locked);
    QString verify(const QString &file);
    void exportFile(const QString &file, const QString &dest);
    QStringList history() const;

    void start(Policy policy, QString device, int link);
    void append(qint64 usec, int wireLength, const uchar *data, int captured);
    void rotateIfDue();
    void seal();
    void finish();
    qint64 written = 0, packets = 0;
    int sealed = 0;

private:
    void reserve();
    void indexPacket(qint64 ms, int wireLength, const uchar *data, int captured);
    void publish(qint64 bytes, bool recovered);
    void write(QByteArrayView bytes);
    void audit(const QString &action, const QString &file);
    QString path(const QString &name) const;
    QSqlDatabase db;
    QString directory, source, name;
    int linkType = 0;
    Policy limits;
    QFile output;
    QElapsedTimer age;
    QCryptographicHash hash{QCryptographicHash::Sha256};
    QHash<QString, Flow> flows;
    int segmentPackets = 0;
    qint64 first = 0, last = 0;
};
}
