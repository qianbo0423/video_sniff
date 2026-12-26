#pragma once
#include <QString>

struct CapturePlan {
    enum View { All, Video, Dlna } view = All;
    QString bpf, explanation, question;
};

class IntentDialogState {
public:
    CapturePlan reply(const QString &text);
private:
    QString host, topic;
    bool waitingForTv = false;
};
