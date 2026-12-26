#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

// One redirect policy: traffic to any of `hosts` (domain or IP literals)
// is transparently redirected to `target` ("ip:port").
struct RedirectRule {
    bool enabled = true;
    bool blockQuic = true; // also drop outbound UDP/443 to the hosts (HTTP/3 bypass)
    QString hosts;         // comma/space separated domains or IPs
    QString target;        // "ip:port"
    QString note;
};

inline QJsonObject ruleToJson(const RedirectRule &r)
{
    QJsonObject o;
    o["enabled"] = r.enabled;
    o["block_quic"] = r.blockQuic;
    o["hosts"] = r.hosts;
    o["target"] = r.target;
    o["note"] = r.note;
    return o;
}

inline RedirectRule ruleFromJson(const QJsonObject &o)
{
    RedirectRule r;
    r.enabled = o.value("enabled").toBool(true);
    r.blockQuic = o.value("block_quic").toBool(true);
    r.hosts = o.value("hosts").toString();
    r.target = o.value("target").toString();
    r.note = o.value("note").toString();
    return r;
}

// Loads/saves the rule list as a JSON document next to the executable.
namespace rulesstore {
QVector<RedirectRule> load(const QString &path, QString *err = nullptr);
bool save(const QString &path, const QVector<RedirectRule> &rules, QString *err = nullptr);
} // namespace rulesstore
