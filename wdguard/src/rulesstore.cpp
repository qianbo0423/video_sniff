#include "rulesstore.h"

#include <QFile>
#include <QJsonDocument>

namespace rulesstore {

QVector<RedirectRule> load(const QString &path, QString *err)
{
    QVector<RedirectRule> rules;
    QFile f(path);
    if (!f.exists())
        return rules;
    if (!f.open(QIODevice::ReadOnly)) {
        if (err)
            *err = QString("cannot open %1: %2").arg(path, f.errorString());
        return rules;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    const QJsonArray arr = doc.object().value("rules").toArray();
    for (const auto &v : arr)
        rules.append(ruleFromJson(v.toObject()));
    return rules;
}

bool save(const QString &path, const QVector<RedirectRule> &rules, QString *err)
{
    QJsonArray arr;
    for (const RedirectRule &r : rules)
        arr.append(ruleToJson(r));
    QJsonObject root;
    root["rules"] = arr;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err)
            *err = QString("cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}

} // namespace rulesstore
