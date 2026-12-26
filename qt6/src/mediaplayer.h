#pragma once

#include <QDialog>
#include <QString>

class QLabel;
class QPushButton;
class QSlider;
class QTimer;
class QWidget;
class QShowEvent;
class QCloseEvent;

namespace media {

// True when a local VLC installation with libvlc.dll can be used for embedded playback.
bool embeddedPlayerAvailable();

// Plays a reconstructed media file (PS / H.264 / H.265 / AAC). Uses an in-app
// VLC (libvlc) dialog when available, otherwise launches an external player
// (VLC / ffplay / mpv). Returns an empty string on success, otherwise an error
// message. `external` is set to true when an external player process was started.
QString playFile(QWidget *parent, const QString &filePath, const QString &title,
                 bool *external = nullptr);

class RtpPlayerDialog : public QDialog
{
    Q_OBJECT
public:
    struct Impl;

    RtpPlayerDialog(const QString &filePath, const QString &title,
                    QWidget *parent = nullptr);
    ~RtpPlayerDialog() override;

    bool isReady() const;
    bool externalLaunched() const { return m_externalLaunched; }

protected:
    void showEvent(QShowEvent *event) override;
    void closeEvent(QCloseEvent *event) override;

private:
    void startPlayback();
    void togglePlay();
    void stopPlayback();
    void updatePosition();
    void updateTimeLabel(qint64 ms, qint64 length);
    void seekTo(int ms);
    void setVolume(int volume);
    void openExternal();

    Impl *m_impl = nullptr;

    QString m_filePath;
    QString m_title;
    QWidget *m_videoSurface = nullptr;
    QLabel *m_infoLabel = nullptr;
    QPushButton *m_playPauseBtn = nullptr;
    QPushButton *m_stopBtn = nullptr;
    QPushButton *m_externalBtn = nullptr;
    QSlider *m_positionSlider = nullptr;
    QLabel *m_timeLabel = nullptr;
    QSlider *m_volumeSlider = nullptr;
    QTimer *m_timer = nullptr;
    bool m_started = false;
    bool m_dragging = false;
    bool m_errorShown = false;
    bool m_externalLaunched = false;
};

} // namespace media
