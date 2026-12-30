#include "mainwindow.h"
#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSettings>
#include <QTemporaryDir>
#include <cassert>
#include <QRegularExpression>

int main(int argc, char **argv)
{
    QApplication app(argc,argv);
    QTemporaryDir temp;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,temp.path());
    MainWindow window;
    auto *lang = window.findChild<QComboBox*>("uiLanguage");
    auto *input = window.findChild<QLineEdit*>("aiPrompt");
    auto *answer = window.findChild<QPlainTextEdit*>("aiAnswer");
    auto *model = input->parentWidget()->findChild<QComboBox*>();
    auto *title = input->parentWidget()->findChild<QLabel*>("heading");
    assert(lang && lang->isEnabled() && title && model);
    input->setText("draft");
    for (int i : {1,0,1}) {
        lang->setCurrentIndex(i);
        assert(title->text().contains(i ? "Local Ollama" : "本机 Ollama"));
        assert(answer->placeholderText().contains(i ? "Protocol stats" : "协议统计"));
        assert(input->placeholderText().contains(i ? "Capture UDP" : "开始抓 UDP"));
        assert(model->toolTip().contains(i ? "locally installed" : "本机已安装"));
        assert(input->text()=="draft");
    }
    auto submit = [&](QString command, QString expected) {
        answer->clear();
        input->setText(command);
        input->returnPressed();
        const auto text = answer->toPlainText();
        assert(text.contains("You · ") && text.contains(expected));
        assert(!text.contains(QRegularExpression("[一-龥]")));
    };
    submit("Status","Not capturing");
    submit("Show all","Filter All");
    submit("Open media streams","No packets");
    submit("Stop capture","No capture");
    model->setEditText("");
    submit("Explain","Select a local Ollama model");
    qInfo("Assistant language tests passed");
    return 0;
}
