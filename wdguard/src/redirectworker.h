#pragma once

#include <QAtomicInt>
#include <QThread>
#include <QVector>

#include "rulesstore.h"

// Background thread that opens WinDivert and NAT-redirects matched traffic:
// outbound packets to any rule host are rewritten to the rule target, and
// return traffic is rewritten back so the TCP/UDP session stays coherent.
class RedirectWorker : public QThread
{
    Q_OBJECT
public:
    explicit RedirectWorker(QVector<RedirectRule> rules, QObject *parent = nullptr);
    ~RedirectWorker() override;

    void requestStop() { m_stop = 1; }
    QString errorText() const { return m_error; }
    quint64 redirectedPackets() const { return m_redirected; }
    quint64 quicBlocked() const { return m_quicBlocked; }
    quint64 matchedPackets() const { return m_redirected + m_quicBlocked; }

signals:
    void statsUpdated(quint64 redirected, quint64 quicBlocked);

protected:
    void run() override;

private:
    quint64 m_redirected = 0;
    quint64 m_quicBlocked = 0;
    QAtomicInt m_stop;
    QString m_error;
    QVector<RedirectRule> m_rules;
};
