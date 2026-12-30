#include "archive.h"
#include <QDataStream>
#include <QDir>
#include <QRegularExpression>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QtEndian>

namespace forensic {
namespace {
QSqlQuery sql(const QSqlDatabase &db, const QString &statement, const QVariantList &args = {})
{
    QSqlQuery q(db);
    if (!q.prepare(statement)) throw q.lastError().text();
    for (const auto &arg : args) q.addBindValue(arg);
    if (!q.exec()) throw q.lastError().text();
    return q;
}

struct Transaction {
    QSqlDatabase &db;
    bool active = true;
    explicit Transaction(QSqlDatabase &connection) : db(connection) { sql(db, "BEGIN IMMEDIATE"); }
    void commit() {
        if (!db.commit()) throw db.lastError().text();
        active = false;
    }
    ~Transaction() { if (active) db.rollback(); }
};
}

Archive::~Archive()
{
    if (!db.isValid()) return;
    const auto connection = db.connectionName();
    db.close();
    db = {};
    QSqlDatabase::removeDatabase(connection);
}

void Archive::open(const QString &root)
{
    if (!QDir().mkpath(root)) throw QString("Cannot create archive: ") + root;
    directory = QDir(root).canonicalPath();
    if (directory.isEmpty()) throw QString("Invalid archive path");
    db = QSqlDatabase::addDatabase("QSQLITE", QUuid::createUuid().toString());
    db.setDatabaseName(QDir(directory).filePath("index.sqlite"));
    db.setConnectOptions("QSQLITE_BUSY_TIMEOUT=5000");
    if (!db.open()) throw db.lastError().text();
    sql(db, "PRAGMA foreign_keys=ON");
    sql(db, "PRAGMA journal_mode=WAL");
    sql(db, "CREATE TABLE IF NOT EXISTS chunks(file TEXT PRIMARY KEY,device TEXT,first INTEGER,"
            "last INTEGER,bytes INTEGER,sha TEXT,locked INTEGER NOT NULL DEFAULT 0)");
    sql(db, "CREATE TABLE IF NOT EXISTS flows(file TEXT REFERENCES chunks(file) ON DELETE CASCADE,"
            "a TEXT,pa INTEGER,b TEXT,pb INTEGER,proto TEXT,first INTEGER,last INTEGER,"
            "packets INTEGER,sent INTEGER,received INTEGER)");
    for (const QString field : {"file","last","a","b","pa","pb","proto"})
        sql(db, "CREATE INDEX IF NOT EXISTS idx_" + field + " ON flows(" + field + ")");
    sql(db, "CREATE TABLE IF NOT EXISTS audit(time INTEGER,action TEXT,file TEXT)");
}

QString Archive::path(const QString &file) const
{
    static const QRegularExpression valid(R"(^[0-9a-f]{32}\.pcap$)");
    const auto full = QDir(directory).filePath(file);
    if (!valid.match(file).hasMatch() || QFileInfo(full).isSymLink())
        throw QString("Invalid archive file: ") + file;
    return full;
}

void Archive::audit(const QString &action, const QString &file)
{
    sql(db, "INSERT INTO audit VALUES(?,?,?)", {QDateTime::currentMSecsSinceEpoch(),action,file});
}

QStringList Archive::history() const
{
    QStringList lines;
    auto q = sql(db, "SELECT time,action,file FROM audit ORDER BY rowid DESC LIMIT 300");
    while (q.next())
        lines << QDateTime::fromMSecsSinceEpoch(q.value(0).toLongLong()).toString("yyyy-MM-dd HH:mm:ss")
              + "  " + q.value(1).toString() + "  " + q.value(2).toString();
    return lines;
}

qint64 Archive::usage() const
{
    auto q = sql(db, "SELECT coalesce(sum(bytes),0) FROM chunks");
    if (!q.next()) throw q.lastError().text();
    return q.value(0).toLongLong();
}

QVector<Result> Archive::search(const Filter &f) const
{
    QString statement = "SELECT a,pa,b,pb,proto,f.first,f.last,packets,sent,received,"
                        "c.file,sha,device,locked FROM flows f JOIN chunks c ON c.file=f.file "
                        "WHERE f.last>=? AND f.first<?";
    QVariantList args{f.from,f.until};
    if (!f.ip.isEmpty()) { statement += " AND (a=? OR b=?)"; args << f.ip << f.ip; }
    if (f.port >= 0) { statement += " AND (pa=? OR pb=?)"; args << f.port << f.port; }
    if (!f.protocol.isEmpty()) { statement += " AND proto=?"; args << f.protocol; }
    statement += " ORDER BY f.last DESC,f.rowid DESC LIMIT 201 OFFSET ?";
    args << f.offset;
    auto q = sql(db, statement, args);
    QVector<Result> rows;
    while (q.next()) {
        Flow flow{q.value(0).toString(),q.value(2).toString(),q.value(4).toString(),
                  q.value(1).toInt(),q.value(3).toInt(),q.value(5).toLongLong(),
                  q.value(6).toLongLong(),q.value(7).toLongLong(),q.value(8).toLongLong(),
                  q.value(9).toLongLong()};
        rows.append({flow,q.value(10).toString(),q.value(11).toString(),
                     q.value(12).toString(),q.value(13).toBool()});
    }
    return rows;
}

void Archive::protect(const QString &file, bool locked)
{
    Transaction transaction(db);
    auto q = sql(db, "UPDATE chunks SET locked=? WHERE file=?", {int(locked),file});
    if (q.numRowsAffected() != 1) throw QString("Segment no longer available");
    audit(locked ? "LOCK" : "UNLOCK", file);
    transaction.commit();
}

QString Archive::verify(const QString &file)
{
    auto q = sql(db, "SELECT sha FROM chunks WHERE file=?", {file});
    if (!q.next()) throw QString("Segment no longer available");
    QFile input(path(file));
    QCryptographicHash sha(QCryptographicHash::Sha256);
    if (!input.open(QIODevice::ReadOnly) || !sha.addData(&input)
        || sha.result().toHex() != q.value(0).toByteArray()) {
        audit("VERIFY FAILED",file);
        throw QString("SHA-256 mismatch or unreadable file: ") + file;
    }
    audit("VERIFY OK",file);
    return input.fileName();
}

void Archive::exportFile(const QString &file, const QString &dest)
{
    const QString src = verify(file);
    if (QFileInfo(dest).canonicalPath() == directory || !QFile::copy(src,dest))
        throw QString("Choose a new file outside the archive");
    audit("EXPORT",file);
}

void Archive::start(Policy policy, QString device, int link)
{
    if (policy.chunk < 41 || policy.quota < policy.chunk || policy.seconds < 1 ||
        policy.days < 1 || !isSupportedLinkType(link))
        throw QString("Invalid policy or unsupported link type");
    limits = policy;
    source = device;
    linkType = link;
    audit("START",source);
}

// Reserve a whole segment before writing. Never evict a protected file.
void Archive::reserve()
{
    const auto cutoff = QDateTime::currentMSecsSinceEpoch() - limits.days * 86400000LL;
    Transaction transaction(db);
    auto total = usage();
    auto q = sql(db, "SELECT file,bytes,last FROM chunks WHERE locked=0 ORDER BY last,rowid");
    QVector<QString> victims;
    while (q.next()) {
        if (total + limits.chunk <= limits.quota && q.value(2).toLongLong() >= cutoff) break;
        victims.append(q.value(0).toString());
        total -= q.value(1).toLongLong();
    }
    q.finish();
    if (total + limits.chunk > limits.quota) throw QString("Quota reserved by locked evidence");
    for (const auto &file : victims) {
        const auto full = path(file);
        if (QFile::exists(full) && !QFile::rename(full,full+".retired")) throw QString("Cannot rotate ") + full;
        sql(db, "DELETE FROM chunks WHERE file=?", {file});
        audit("ROTATE",file);
    }
    transaction.commit();
    for (const auto &file : victims) {
        const QString retired = path(file) + ".retired";
        if (QFile::exists(retired) && !QFile::remove(retired)) throw QString("Cannot remove ") + retired;
    }
}

void Archive::write(QByteArrayView bytes)
{
    if (output.write(bytes.data(), bytes.size()) != bytes.size()) throw output.errorString();
    hash.addData(bytes);
    written += bytes.size();
}

void Archive::append(qint64 usec, int wireLength, const uchar *data, int captured)
{
    if (captured < 0 || captured > 262144 || captured > wireLength ||
        captured + 40 > limits.chunk || usec < 0 || usec/1000000 > 0xffffffffLL)
        throw QString("Invalid packet size or timestamp");
    const auto ms = usec / 1000;
    if (output.isOpen() && (output.pos()+16+captured > limits.chunk ||
        ms-first >= limits.seconds*1000LL || segmentPackets >= 25000)) seal();
    if (!output.isOpen()) {
        name = QUuid::createUuid().toString(QUuid::Id128);
        name += ".pcap";
        output.setFileName(path(name) + ".part");
        if (!output.open(QIODevice::WriteOnly | QIODevice::NewOnly)) throw output.errorString();
        try { reserve(); }
        catch (...) { output.remove(); throw; }
        age.start();
        first = last = ms;
        hash.reset();
        QByteArray header;
        QDataStream out(&header,QIODevice::WriteOnly);
        out.setByteOrder(QDataStream::LittleEndian);
        out << quint32(0xa1b2c3d4) << quint16(2) << quint16(4) << quint32(0)
            << quint32(0) << quint32(262144) << quint32(linkType);
        write(header);
    }
    quint32 header[] = {qToLittleEndian(quint32(usec/1000000)),qToLittleEndian(quint32(usec%1000000)),
                        qToLittleEndian(quint32(captured)),qToLittleEndian(quint32(wireLength))};
    write(QByteArrayView(reinterpret_cast<const char *>(header),sizeof(header)));
    write(QByteArrayView(reinterpret_cast<const char *>(data),captured));
    ++packets;
    indexPacket(ms,wireLength,data,captured);
}

void Archive::indexPacket(qint64 ms, int wireLength, const uchar *data, int captured)
{
    if (!segmentPackets++) first = last = ms;
    first = qMin(first,ms);
    last = qMax(last,ms);
    PacketRecord r;
    PktCount stats;
    parseLinkFrame(data,wireLength,captured,linkType,packets,QDateTime::fromMSecsSinceEpoch(ms),r,stats);
    auto a = r.srcIp.isEmpty() ? r.srcMac : r.srcIp;
    auto b = r.dstIp.isEmpty() ? r.dstMac : r.dstIp;
    auto proto = r.transport.isEmpty() ? r.proto : r.transport;
    const bool reverse = std::tie(a,r.srcPort) > std::tie(b,r.dstPort);
    if (reverse) { a.swap(b); std::swap(r.srcPort,r.dstPort); }
    const auto key = proto + "|" + a + "|" + QString::number(r.srcPort) + "|" + b + "|" + QString::number(r.dstPort);
    Flow &flow = flows[key];
    if (!flow.packets) flow = {a,b,proto,r.srcPort,r.dstPort,ms,ms};
    ++flow.packets;
    flow.first = qMin(ms,flow.first);
    flow.last = qMax(ms,flow.last);
    (reverse ? flow.received : flow.sent) += wireLength;
}

void Archive::rotateIfDue()
{
    if (output.isOpen() && age.elapsed() >= limits.seconds*1000LL) seal();
}

void Archive::seal()
{
    if (!output.isOpen()) return;
    if (!output.flush()) throw output.errorString();
    const auto bytes = output.size();
    output.close();
    publish(bytes,false);
    ++sealed;
}

void Archive::finish()
{
    seal();
    audit("STOP",source);
}

void Archive::publish(qint64 bytes, bool recovered)
{
    Transaction transaction(db);
    sql(db, "INSERT INTO chunks VALUES(?,?,?,?,?,?,?)",
        {name,source,first,last,bytes,QString::fromLatin1(hash.result().toHex()),int(recovered)});
    QSqlQuery q(db);
    if (!q.prepare("INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?)")) throw q.lastError().text();
    for (const Flow &f : std::as_const(flows)) {
        const QVariantList values{name,f.a,f.pa,f.b,f.pb,f.proto,f.first,f.last,f.packets,f.sent,f.received};
        for (int i=0; i<values.size(); ++i) q.bindValue(i,values.at(i));
        if (!q.exec()) throw q.lastError().text();
    }
    audit(recovered ? "RECOVER" : "SEAL",name);
    if (output.fileName() != path(name) && !output.rename(path(name))) throw output.errorString();
    transaction.commit();
    flows.clear();
    segmentPackets = 0;
}

// Called only under the directory lock, before the recorder starts. Never
// truncate a partial frame or infer a pre-crash integrity hash.
QStringList Archive::recover()
{
    QStringList incomplete;
    const QDir dir(directory);
    static const QRegularExpression pattern(R"(^([a-f0-9]{32}\.pcap)(\.retired|\.part)?$)");
    for (const auto &entry : dir.entryList(QDir::Files | QDir::NoSymLinks)) {
        const auto match = pattern.match(entry);
        if (!match.hasMatch()) continue;
        name = match.captured(1);
        auto q = sql(db,"SELECT 1 FROM chunks WHERE file=?",{name});
        const bool indexed = q.next();
        q.finish();
        const QString full = dir.filePath(entry);
        if (entry.endsWith(".retired")) {
            if (indexed) {
                if (!QFile::rename(full,path(name))) incomplete << entry;
            } else {
                auto removed = sql(db,"SELECT 1 FROM audit WHERE file=? AND action='ROTATE'",{name});
                if (!removed.next() || !QFile::remove(full)) incomplete << entry;
            }
            continue;
        }
        if (indexed) {
            if (entry != name) incomplete << entry;
            continue;
        }
        output.setFileName(full);
        if (!output.open(QIODevice::ReadOnly)) { incomplete << entry; continue; }
        const auto header = output.read(24);
        hash.reset();
        hash.addData(header);
        flows.clear();
        segmentPackets = 0;
        bool valid = header.size() == 24 && header.startsWith(QByteArray::fromHex("d4c3b2a102000400"))
                     && output.size() <= (256LL<<20);
        if (valid) {
            linkType = qFromLittleEndian<quint32>(header.constData()+20);
            valid = isSupportedLinkType(linkType);
        }
        while (valid && !output.atEnd()) {
            const auto h = output.read(16);
            if (h.size()!=16 || segmentPackets >= 25000) { valid = false; break; }
            const auto field = [&](int pos) { return qFromLittleEndian<quint32>(h.constData()+pos); };
            const auto cap = field(8), wire = field(12);
            if (cap > 262144 || wire < cap || wire > INT_MAX || field(4) >= 1000000) { valid=false; break; }
            const auto raw = output.read(cap);
            if (raw.size()!=cap) { valid=false; break; }
            hash.addData(h);
            hash.addData(raw);
            indexPacket(field(0)*1000LL + field(4)/1000,wire,
                        reinterpret_cast<const uchar *>(raw.constData()),cap);
        }
        const auto bytes = output.size();
        valid = valid && output.pos() == bytes && segmentPackets > 0;
        output.close();
        if (valid) {
            source = "Recovered";
            publish(bytes,true);
        } else incomplete << entry;
    }
    flows.clear();
    segmentPackets = 0;
    return incomplete;
}
}
