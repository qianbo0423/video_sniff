#include "rca/window.h"
#include "security/securitywindow.h"
#include <QApplication>
#include <QTranslator>
#include <QLabel>
#include <QLineEdit>
#include <QAbstractButton>
#include <QComboBox>
#include <QRegularExpression>
#include <QTreeWidget>
#include <cassert>

static void checkEnglish(QWidget *window)
{
    auto check = [](const QString &s) {
        if (s.contains(QRegularExpression("[一-龥]"))) qFatal("Untranslated: %s",qPrintable(s));
    };
    check(window->windowTitle());
    for (auto *w : window->findChildren<QWidget*>()) check(w->toolTip());
    for (auto *w : window->findChildren<QLabel*>()) check(w->text());
    for (auto *w : window->findChildren<QAbstractButton*>()) check(w->text());
    for (auto *w : window->findChildren<QLineEdit*>()) check(w->placeholderText());
    for (auto *w : window->findChildren<QComboBox*>()) check(w->itemText(0));
    for (auto *w : window->findChildren<QTreeWidget*>()) {
        for (int i=-1; i<w->topLevelItemCount(); ++i) {
            auto *item = i<0 ? w->headerItem() : w->topLevelItem(i);
            for (int j=0; j<w->columnCount(); ++j) {
                check(item->text(j));
                check(item->toolTip(j));
            }
            check(item->data(2,Qt::UserRole).toString());
        }
    }
}

int main(int argc, char **argv)
{
    QApplication app(argc,argv);
    QTranslator english;
    if (!english.load(":/i18n/sniff_en.qm")) return 1;
    PacketRecord p;
    p.srcIp="192.0.2.1";
    p.dstIp="192.0.2.2";
    p.timestamp=QDateTime::fromMSecsSinceEpoch(100);
    p.parsedHttp=true;
    p.proto="HTTP";
    QVector<PacketRecord> records{p};
    p.parsedHttp=false;
    p.proto="RTP";
    p.rtp.valid=true;
    p.rtp.codec="H264";
    records.append(p);
    p.rtp.seq=3;
    p.timestamp=p.timestamp.addMSecs(700);
    records.append(p);
    QWidget parent;
    auto *security = security::showWindow(&parent,records,[](auto){});
    auto *rca = rca::showWindow(records,[](int){});
    auto *list = rca->findChild<QTreeWidget*>();
    assert(list->topLevelItemCount()==2);
    list->setCurrentItem(list->topLevelItem(1));
    for (auto *table : security->findChildren<QTreeWidget*>())
        if (table->columnCount()==7) table->setCurrentItem(table->topLevelItem(0));
    for (bool en : {true,false,true}) {
        if (en) app.installTranslator(&english);
        else app.removeTranslator(&english);
        app.processEvents();
        assert(list->topLevelItemCount()==2 && list->currentItem()==list->topLevelItem(1));
        assert(list->currentItem()->text(2)==(en?"Video packet gap":"视频到包停顿"));
        assert(list->currentItem()->data(2,Qt::UserRole).toString().contains("700 ms"));
        assert(security->windowTitle()==(en?"Security Center":"安全中心"));
        if (en) {
            checkEnglish(security);
            checkEnglish(rca);
        }
    }
    delete security;
    delete rca;
    qInfo("Center translation tests passed");
    return 0;
}
