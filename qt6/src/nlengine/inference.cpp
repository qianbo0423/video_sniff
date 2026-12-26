#include "nlengine.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QtEndian>
#include <algorithm>
#include <array>
#include <QRegularExpression>

namespace {
struct Model {
    bool poolPadding;
    QString chars;
    QStringList labels;
    QJsonObject vocabulary;
    QVector<float> weights;
    Model(const QString &path, bool padded) : poolPadding(padded) {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly) || f.read(4) != "SNL2") return;
        auto size = f.read(4);
        if (size.size()!=4) return;
        auto meta = QJsonDocument::fromJson(f.read(qFromLittleEndian<quint32>(size.data()))).array();
        if (meta.size()!=3) return;
        chars=meta[0].toString();
        labels=meta[1].toVariant().toStringList();
        vocabulary=meta[2].toObject();
        const int count=(chars.size()+2)*32+48*(32*9+3)+labels.size()*145;
        weights.resize(count);
        if (f.read(reinterpret_cast<char*>(weights.data()),count*4)!=count*4)
            weights.clear();
    }
};
const Model &network(const QString &text)
{
    static const Model original(":/sniffnl_v2.bin", false);
    static const Model bilingual(":/sniffnl_v3.bin", true);
    static const QRegularExpression han("[一-鿿]");
    return text.contains(han) ? original : bilingual;
}
}

QStringList nl::infer(const QString &text)
{
    const auto &model=network(text);
    if (model.weights.isEmpty()) return {};
    const auto *base=model.weights.constData();
    std::array<const float*,40> x{};
    for (int i=0;i<40;++i)
        x[i]=base+32*(i<text.size()?model.chars.indexOf(text[i])+2:0);
    auto p=base+(model.chars.size()+2)*32;
    // v3 was trained with 40 padded positions. Preserve v2 window semantics.
    const int length = model.poolPadding ? 40 : int(text.size());
    float features[144]{};
    for (int k=2;k<=4;++k) {
        auto bias=p+48*32*k;
        for (int c=0;c<48;++c) {
            float &peak=features[(k-2)*48+c];
            for (int i=0;i<=qMin(40-k,length);++i) {
                float v=bias[c];
                for (int j=0;j<32;++j)
                    for (int t=0;t<k;++t)
                        v+=x[i+t][j]*p[j*k+t];
                peak=qMax(peak,v);
            }
            p+=32*k;
        }
        p+=48;
    }
    QStringList result;
    auto bias=p+144*model.labels.size();
    for (int i=0;i<model.labels.size();++i) {
        float score=bias[i];
        for (float v:features) score+=v * *p++;
        if (score>0) result<<model.labels[i];
    }
    return result;
}

QStringList groundedLabels(const QString &text, QString &remaining)
{
    const auto &model=network(text);
    auto predicted=nl::infer(text);
    QStringList labels, matched;
    for (const auto &key:predicted) {
        if (key=="capture" || key=="display" || key=="session" || key=="signaling" || key=="audio") continue;
        for (const auto &word:model.vocabulary.value(key).toString().split(' ')) {
            if (!text.contains(word)) continue;
            if (word[0].unicode()<128) {
                if (!QRegularExpression("(?<![a-z])"+word+"(?![a-z])").match(text).hasMatch())
                    continue;
            }
            if (!labels.contains(key)) labels<<key;
            matched<<word;
        }
    }
    std::sort(matched.begin(),matched.end(),[](const QString &a,const QString &b){ return a.size()>b.size(); });
    remaining=text;
    for (const auto &word:matched) remaining.remove(word);
    return labels;
}
