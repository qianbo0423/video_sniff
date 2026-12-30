#include "assistantcommand.h"
#include <QCoreApplication>
#include <cstdio>
int main(int argc, char **argv) {
    QCoreApplication app(argc,argv);
    using namespace assistant;
    struct Case { QString text; Action action; QString value{}; };
    const Case cases[] = {
        {"Status",Action::State}, {"Protocol stats",Action::State},
        {"Open file",Action::Open}, {"Open media streams",Action::Media},
        {"Show RTP",Action::Filter,"RTP"}, {"Show all",Action::Filter,"ALL"},
        {"Start capture",Action::Start}, {"Stop capture",Action::Stop},
        {"Capture UDP",Action::Start,"UDP"}, {"Show UDP",Action::Filter,"UDP"},
        {"开始抓udp包",Action::Start,"UDP"}, {"请帮我开始抓 UDP 包！",Action::Start,"UDP"},
        {"帮我抓一下 TCP",Action::Start,"TCP"}, {"抓 RTSP",Action::Start,"RTSP"},
        {"开始抓包",Action::Start}, {"只看 UDP 包",Action::Filter,"UDP"},
        {"显示全部",Action::Filter,"全部"}, {"停止抓包",Action::Stop},
        {"不要开始抓udp包",Action::Ask}, {"可以开始抓UDP包吗",Action::Ask},
        {"开始抓UDP包？",Action::Ask}, {"抓XYZ包",Action::Unsupported,"XYZ"},
        {"当前有多少包",Action::State}, {"capture udp packets",Action::Start,"UDP"}
    };
    int i=0;
    for (const auto &c : cases) {
        auto cmd=parse(c.text);
        ++i;
        if(cmd.action!=c.action || cmd.value!=c.value) return i;
    }
    printf("%d command tests passed\n",i);
}
