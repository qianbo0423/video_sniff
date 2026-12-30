#pragma once
#include "archive.h"
#include <QThread>

namespace forensic {
class Recorder : public QThread {
    Q_OBJECT
public:
    QString root, device, error;
    Policy policy;
signals:
    void progress(qint64 packets, qint64 bytes, int sealed, qint64 drops);
protected:
    void run() override;
};
}
