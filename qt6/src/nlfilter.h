#pragma once

#include <QObject>
#include <QString>

class QProcess;

// Natural-language capture-filter helper. Two layers:
//  1. tryRules(): keyword rules, instant, no model needed. Covers the common
//     inputs (protocol names, "排除/不/去掉 XX", ports).
//  2. MiniCPM5-2B via llama-cli (bundled next to the executable) for free-form
//     descriptions. Runs as a QProcess so a slow/failed model never blocks or
//     crashes the UI. Model output is BPF text that the caller still validates
//     with pcap_compile before use.

class AiFilterRunner : public QObject
{
    Q_OBJECT
public:
    explicit AiFilterRunner(QObject *parent = nullptr);

    // Returns true and fills *bpf when the keyword rules understood the input.
    static bool tryRules(const QString &input, QString *bpf);

    // Both pieces must be present: llama-cli.exe next to the executable and
    // the gguf under models/.
    static bool modelAvailable();

    void run(const QString &input); // asynchronous; emits done() exactly once

signals:
    void done(const QString &bpf, const QString &error);

private:
    QProcess *m_proc = nullptr;
};
