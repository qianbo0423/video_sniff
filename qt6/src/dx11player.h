#pragma once

#include <QDialog>
#include <QString>
#include <memory>

#include "mediastream.h"


namespace media {

// Native video player: depacketizes the RTP H.264 / H.265 stream directly in
// memory, decodes it with the Media Foundation decoder MFT backed by D3D11
// hardware decoding, and renders the decoded NV12 textures with D3D11.
class Dx11VideoPlayerDialog : public QDialog
{
    Q_OBJECT
public:
    Dx11VideoPlayerDialog(const QVector<PacketRecord> &records, const StreamInfo &info,
                          const QString &title, QWidget *parent = nullptr);
    ~Dx11VideoPlayerDialog() override;

    bool isReady() const;
    QString errorString() const;

    qint64 durationMs() const;
    int videoWidth() const;
    int videoHeight() const;
    int decodedFrames() const;
    int presentedFrames() const;
    QString backendInfo() const;
    QString currentPositionText() const;
    QString playbackStateName() const;

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void closeEvent(QCloseEvent *event) override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

// Convenience entry point used by the main window: returns an empty string
// after the player dialog was closed normally, otherwise an error message.
QString playRtpVideo(QWidget *parent, const QVector<PacketRecord> &records, const StreamInfo &info,
                     const QString &title);

} // namespace media
