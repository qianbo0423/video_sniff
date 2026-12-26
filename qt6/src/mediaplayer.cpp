#include "mediaplayer.h"

#include <QColor>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPalette>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QSizePolicy>
#include <QSlider>
#include <QStandardPaths>
#include <QTimer>
#include <QVBoxLayout>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace media {

namespace {

#ifdef Q_OS_WIN

QString findVlcDirectory()
{
    QStringList candidates;
    const QString env = qEnvironmentVariable("VLC_HOME").trimmed();
    if (!env.isEmpty())
        candidates << env;
    candidates << QDir(QCoreApplication::applicationDirPath())
                      .filePath(QStringLiteral("vlc"));

    const QStringList regKeys = {
        QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\VideoLAN\\VLC"),
        QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\VideoLAN\\VLC"),
        QStringLiteral("HKEY_CURRENT_USER\\SOFTWARE\\VideoLAN\\VLC")
    };
    for (const QString &key : regKeys) {
        QSettings reg(key, QSettings::NativeFormat);
        const QString dir = reg.value(QStringLiteral("InstallDir")).toString().trimmed();
        if (!dir.isEmpty())
            candidates << dir;
    }

    const QStringList pathDirs =
        qEnvironmentVariable("PATH").split(QLatin1Char(';'), Qt::SkipEmptyParts);
    for (const QString &dir : pathDirs) {
        QString clean = dir.trimmed();
        if (clean.startsWith(QLatin1Char('"')) && clean.endsWith(QLatin1Char('"')))
            clean = clean.mid(1, clean.size() - 2);
        if (!clean.isEmpty())
            candidates << clean;
    }

    candidates << QStringLiteral("C:/Program Files/VideoLAN/VLC")
               << QStringLiteral("C:/Program Files (x86)/VideoLAN/VLC");

    for (const QString &candidate : candidates) {
        if (candidate.trimmed().isEmpty())
            continue;
        const QString dir = QDir::cleanPath(candidate);
        if (QFileInfo::exists(QDir(dir).filePath(QStringLiteral("libvlc.dll")))
            && QFileInfo::exists(QDir(dir).filePath(QStringLiteral("libvlccore.dll"))))
            return dir;
    }
    return QString();
}

bool findExternalPlayer(const QString &filePath, const QString &title,
                        QString *program, QStringList *args)
{
    const QString suffix = QFileInfo(filePath).suffix().toLower();

    QString vlcExe;
    const QString vlcDir = findVlcDirectory();
    if (!vlcDir.isEmpty())
        vlcExe = QDir(vlcDir).filePath(QStringLiteral("vlc.exe"));
    if (vlcExe.isEmpty() || !QFileInfo::exists(vlcExe))
        vlcExe = QStandardPaths::findExecutable(QStringLiteral("vlc"));
    if (vlcExe.isEmpty() || !QFileInfo::exists(vlcExe)) {
        const QStringList fallbacks = {
            QStringLiteral("C:/Program Files/VideoLAN/VLC/vlc.exe"),
            QStringLiteral("C:/Program Files (x86)/VideoLAN/VLC/vlc.exe")
        };
        for (const QString &candidate : fallbacks) {
            if (QFileInfo::exists(candidate)) {
                vlcExe = candidate;
                break;
            }
        }
    }
    if (!vlcExe.isEmpty() && QFileInfo::exists(vlcExe)) {
        *program = vlcExe;
        *args = {QStringLiteral("--no-video-title-show"), filePath};
        return true;
    }

    const QString ffplay = QStandardPaths::findExecutable(QStringLiteral("ffplay"));
    if (!ffplay.isEmpty()) {
        *program = ffplay;
        QStringList a;
        if (suffix == QLatin1String("h264"))
            a << QStringLiteral("-f") << QStringLiteral("h264");
        else if (suffix == QLatin1String("h265"))
            a << QStringLiteral("-f") << QStringLiteral("hevc");
        else if (suffix == QLatin1String("ps"))
            a << QStringLiteral("-f") << QStringLiteral("mpeg");
        else if (suffix == QLatin1String("aac"))
            a << QStringLiteral("-f") << QStringLiteral("aac");
        a << QStringLiteral("-autoexit") << QStringLiteral("-window_title") << title
          << filePath;
        *args = a;
        return true;
    }

    const QString mpv = QStandardPaths::findExecutable(QStringLiteral("mpv"));
    if (!mpv.isEmpty()) {
        *program = mpv;
        *args = QStringList{filePath};
        return true;
    }
    return false;
}

#else // !Q_OS_WIN

bool findExternalPlayer(const QString &filePath, const QString &title,
                        QString *program, QStringList *args)
{
    Q_UNUSED(title);
    const QStringList names = {
        QStringLiteral("vlc"), QStringLiteral("ffplay"), QStringLiteral("mpv")
    };
    const QString suffix = QFileInfo(filePath).suffix().toLower();
    for (const QString &name : names) {
        const QString exe = QStandardPaths::findExecutable(name);
        if (exe.isEmpty())
            continue;
        *program = exe;
        if (name == QLatin1String("vlc")) {
            *args = {QStringLiteral("--no-video-title-show"), filePath};
        } else if (name == QLatin1String("ffplay")) {
            QStringList a;
            if (suffix == QLatin1String("h264"))
                a << QStringLiteral("-f") << QStringLiteral("h264");
            else if (suffix == QLatin1String("h265"))
                a << QStringLiteral("-f") << QStringLiteral("hevc");
            else if (suffix == QLatin1String("ps"))
                a << QStringLiteral("-f") << QStringLiteral("mpeg");
            else if (suffix == QLatin1String("aac"))
                a << QStringLiteral("-f") << QStringLiteral("aac");
            a << QStringLiteral("-autoexit") << filePath;
            *args = a;
        } else {
            *args = QStringList{filePath};
        }
        return true;
    }
    return false;
}

#endif // Q_OS_WIN

bool launchExternal(const QString &filePath, const QString &title, QString *error)
{
    QString program;
    QStringList args;
    if (!findExternalPlayer(filePath, title, &program, &args)) {
        if (error) {
            *error = QCoreApplication::translate("Sniff", "未找到可用播放器。请安装 64 位 VLC（推荐，可播放 PS / H.264 / H.265 / AAC），或安装 ffplay / mpv；也可以使用“导出选中流”保存后用其他播放器打开。");
        }
        return false;
    }
    if (!QProcess::startDetached(program, args)) {
        if (error)
            *error = QCoreApplication::translate("Sniff", "启动外部播放器失败：%1").arg(program);
        return false;
    }
    return true;
}

QString formatTime(qint64 ms)
{
    if (ms < 0)
        ms = 0;
    const qint64 totalSeconds = ms / 1000;
    const qint64 hours = totalSeconds / 3600;
    const qint64 minutes = (totalSeconds / 60) % 60;
    const qint64 seconds = totalSeconds % 60;
    if (hours > 0) {
        return QStringLiteral("%1:%2:%3")
            .arg(hours)
            .arg(minutes, 2, 10, QLatin1Char('0'))
            .arg(seconds, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("%1:%2")
        .arg(minutes, 2, 10, QLatin1Char('0'))
        .arg(seconds, 2, 10, QLatin1Char('0'));
}

} // namespace

struct RtpPlayerDialog::Impl {
#ifdef Q_OS_WIN
    typedef void *(*VlcNewFn)(int, const char *const *);
    typedef void (*VlcReleaseFn)(void *);
    typedef void *(*MediaNewPathFn)(void *, const char *);
    typedef void (*MediaReleaseFn)(void *);
    typedef void *(*MediaPlayerNewFromMediaFn)(void *);
    typedef void (*MediaPlayerReleaseFn)(void *);
    typedef void (*MediaPlayerSetHwndFn)(void *, void *);
    typedef int (*MediaPlayerPlayFn)(void *);
    typedef void (*MediaPlayerStopFn)(void *);
    typedef void (*MediaPlayerSetPauseFn)(void *, int);
    typedef int (*MediaPlayerGetStateFn)(void *);
    typedef qint64 (*MediaPlayerGetLengthFn)(void *);
    typedef qint64 (*MediaPlayerGetTimeFn)(void *);
    typedef void (*MediaPlayerSetTimeFn)(void *, qint64);
    typedef int (*AudioSetVolumeFn)(void *, int);
    typedef const char *(*ErrmsgFn)();

    HMODULE module = nullptr;
    VlcNewFn p_vlc_new = nullptr;
    VlcReleaseFn p_vlc_release = nullptr;
    MediaNewPathFn p_media_new_path = nullptr;
    MediaReleaseFn p_media_release = nullptr;
    MediaPlayerNewFromMediaFn p_mp_new = nullptr;
    MediaPlayerReleaseFn p_mp_release = nullptr;
    MediaPlayerSetHwndFn p_mp_set_hwnd = nullptr;
    MediaPlayerPlayFn p_mp_play = nullptr;
    MediaPlayerStopFn p_mp_stop = nullptr;
    MediaPlayerSetPauseFn p_mp_set_pause = nullptr;
    MediaPlayerGetStateFn p_mp_get_state = nullptr;
    MediaPlayerGetLengthFn p_mp_get_length = nullptr;
    MediaPlayerGetTimeFn p_mp_get_time = nullptr;
    MediaPlayerSetTimeFn p_mp_set_time = nullptr;
    AudioSetVolumeFn p_audio_set_volume = nullptr;
    ErrmsgFn p_errmsg = nullptr;

    void *instance = nullptr;
    void *mediaPlayer = nullptr;
    QString lastError;

    void unload()
    {
        if (mediaPlayer) {
            if (p_mp_stop)
                p_mp_stop(mediaPlayer);
            if (p_mp_release)
                p_mp_release(mediaPlayer);
            mediaPlayer = nullptr;
        }
        if (instance) {
            if (p_vlc_release)
                p_vlc_release(instance);
            instance = nullptr;
        }
        if (module) {
            FreeLibrary(module);
            module = nullptr;
        }
    }
#endif
    qint64 length = 0;
};

namespace {

#ifdef Q_OS_WIN
bool loadVlc(RtpPlayerDialog::Impl *d, const QString &vlcDir,
             const QString &filePath)
{
    const QString dllPath = QDir::toNativeSeparators(
        QDir(vlcDir).filePath(QStringLiteral("libvlc.dll")));
    d->module = LoadLibraryExW(reinterpret_cast<LPCWSTR>(dllPath.utf16()), nullptr,
                               LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!d->module) {
        d->lastError = QCoreApplication::translate("Sniff", "无法加载 %1（错误 %2）")
                           .arg(dllPath)
                           .arg(GetLastError());
        return false;
    }

#define VLC_RESOLVE_REQUIRED(member, symbol)                                      \
    do {                                                                          \
        d->member = reinterpret_cast<decltype(d->member)>(                        \
            reinterpret_cast<void *>(GetProcAddress(d->module, symbol)));         \
        if (!d->member) {                                                         \
            d->lastError = QCoreApplication::translate("Sniff", "libvlc.dll 缺少导出函数 %1")           \
                               .arg(QString::fromLatin1(symbol));                 \
            d->unload();                                                          \
            return false;                                                         \
        }                                                                         \
    } while (false)

    VLC_RESOLVE_REQUIRED(p_vlc_new, "libvlc_new");
    VLC_RESOLVE_REQUIRED(p_vlc_release, "libvlc_release");
    VLC_RESOLVE_REQUIRED(p_media_new_path, "libvlc_media_new_path");
    VLC_RESOLVE_REQUIRED(p_media_release, "libvlc_media_release");
    VLC_RESOLVE_REQUIRED(p_mp_new, "libvlc_media_player_new_from_media");
    VLC_RESOLVE_REQUIRED(p_mp_release, "libvlc_media_player_release");
    VLC_RESOLVE_REQUIRED(p_mp_set_hwnd, "libvlc_media_player_set_hwnd");
    VLC_RESOLVE_REQUIRED(p_mp_play, "libvlc_media_player_play");
    VLC_RESOLVE_REQUIRED(p_mp_stop, "libvlc_media_player_stop");
    VLC_RESOLVE_REQUIRED(p_mp_set_pause, "libvlc_media_player_set_pause");
    VLC_RESOLVE_REQUIRED(p_mp_get_state, "libvlc_media_player_get_state");
    VLC_RESOLVE_REQUIRED(p_mp_get_length, "libvlc_media_player_get_length");
    VLC_RESOLVE_REQUIRED(p_mp_get_time, "libvlc_media_player_get_time");
    VLC_RESOLVE_REQUIRED(p_mp_set_time, "libvlc_media_player_set_time");
#undef VLC_RESOLVE_REQUIRED
    d->p_audio_set_volume = reinterpret_cast<decltype(d->p_audio_set_volume)>(
        reinterpret_cast<void *>(GetProcAddress(d->module, "libvlc_audio_set_volume")));
    d->p_errmsg = reinterpret_cast<decltype(d->p_errmsg)>(
        reinterpret_cast<void *>(GetProcAddress(d->module, "libvlc_errmsg")));

    const char *args[] = {"--no-video-title-show", "--quiet"};
    d->instance = d->p_vlc_new(2, args);
    if (!d->instance) {
        d->lastError = QCoreApplication::translate("Sniff", "libvlc_new 初始化失败");
        d->unload();
        return false;
    }

    if (!QFileInfo::exists(filePath)) {
        d->lastError = QCoreApplication::translate("Sniff", "媒体文件不存在：%1").arg(filePath);
        d->unload();
        return false;
    }
    // VLC 3.x expects Windows native separators for libvlc_media_new_path.
    const QString nativePath =
        QDir::toNativeSeparators(QFileInfo(filePath).absoluteFilePath());
    const QByteArray utf8Path = nativePath.toUtf8();
    void *media = d->p_media_new_path(d->instance, utf8Path.constData());
    if (!media) {
        d->lastError = QCoreApplication::translate("Sniff", "无法打开媒体文件：%1").arg(nativePath);
        d->unload();
        return false;
    }
    d->mediaPlayer = d->p_mp_new(media);
    d->p_media_release(media);
    if (!d->mediaPlayer) {
        d->lastError = QCoreApplication::translate("Sniff", "创建 VLC 播放器失败");
        d->unload();
        return false;
    }
    if (d->p_audio_set_volume)
        d->p_audio_set_volume(d->mediaPlayer, 80);
    return true;
}
#endif

} // namespace

bool embeddedPlayerAvailable()
{
#ifdef Q_OS_WIN
    return !findVlcDirectory().isEmpty();
#else
    return false;
#endif
}

QString playFile(QWidget *parent, const QString &filePath, const QString &title,
                 bool *external)
{
    if (external)
        *external = false;

#ifdef Q_OS_WIN
    if (embeddedPlayerAvailable()) {
        RtpPlayerDialog dlg(filePath, title, parent);
        if (dlg.isReady()) {
            dlg.exec();
            if (external)
                *external = dlg.externalLaunched();
            return QString();
        }
    }
#else
    Q_UNUSED(parent);
#endif

    QString error;
    if (launchExternal(filePath, title, &error)) {
        if (external)
            *external = true;
        return QString();
    }
    return error;
}

RtpPlayerDialog::RtpPlayerDialog(const QString &filePath, const QString &title,
                                 QWidget *parent)
    : QDialog(parent)
    , m_impl(new Impl)
    , m_filePath(filePath)
    , m_title(title)
{
    setWindowTitle(QCoreApplication::translate("Sniff", "RTP 播放 - %1").arg(title));
    resize(1024, 640);
    setMinimumSize(640, 420);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(10, 10, 10, 10);
    root->setSpacing(8);

    m_infoLabel = new QLabel(this);
    m_infoLabel->setObjectName(QStringLiteral("infoLabel"));
    m_infoLabel->setWordWrap(true);
    m_infoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_infoLabel->setStyleSheet(QStringLiteral("color: #aeb2b9; background: transparent;"));
    root->addWidget(m_infoLabel);

    m_videoSurface = new QWidget(this);
    m_videoSurface->setObjectName(QStringLiteral("videoSurface"));
    m_videoSurface->setMinimumHeight(320);
    m_videoSurface->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    m_videoSurface->setAttribute(Qt::WA_NativeWindow, true);
    m_videoSurface->setAttribute(Qt::WA_OpaquePaintEvent, true);
    m_videoSurface->setAttribute(Qt::WA_NoSystemBackground, true);
    m_videoSurface->setAutoFillBackground(true);
    QPalette pal = m_videoSurface->palette();
    pal.setColor(QPalette::Window, QColor(0, 0, 0));
    m_videoSurface->setPalette(pal);
    root->addWidget(m_videoSurface, 1);

    auto *controls = new QHBoxLayout;
    controls->setSpacing(8);

    m_playPauseBtn = new QPushButton(QCoreApplication::translate("Sniff", "暂停"), this);
    m_playPauseBtn->setObjectName(QStringLiteral("playPauseBtn"));
    m_playPauseBtn->setMinimumWidth(68);
    m_stopBtn = new QPushButton(QCoreApplication::translate("Sniff", "停止"), this);
    m_stopBtn->setObjectName(QStringLiteral("stopBtn"));
    m_positionSlider = new QSlider(Qt::Horizontal, this);
    m_positionSlider->setObjectName(QStringLiteral("positionSlider"));
    m_positionSlider->setRange(0, 0);
    m_timeLabel = new QLabel(QStringLiteral("00:00 / --:--"), this);
    m_timeLabel->setObjectName(QStringLiteral("timeLabel"));
    m_timeLabel->setMinimumWidth(116);
    m_timeLabel->setAlignment(Qt::AlignCenter);

    auto *volumeLabel = new QLabel(QCoreApplication::translate("Sniff", "音量"), this);
    m_volumeSlider = new QSlider(Qt::Horizontal, this);
    m_volumeSlider->setObjectName(QStringLiteral("volumeSlider"));
    m_volumeSlider->setRange(0, 100);
    m_volumeSlider->setValue(80);
    m_volumeSlider->setFixedWidth(90);
    m_volumeSlider->setToolTip(QCoreApplication::translate("Sniff", "音量"));
    m_externalBtn = new QPushButton(QCoreApplication::translate("Sniff", "外部播放器"), this);
    m_externalBtn->setToolTip(QCoreApplication::translate("Sniff", "用外部 VLC / ffplay / mpv 打开当前媒体流"));
    auto *closeBtn = new QPushButton(QCoreApplication::translate("Sniff", "关闭"), this);

    controls->addWidget(m_playPauseBtn);
    controls->addWidget(m_stopBtn);
    controls->addWidget(m_positionSlider, 1);
    controls->addWidget(m_timeLabel);
    controls->addSpacing(6);
    controls->addWidget(volumeLabel);
    controls->addWidget(m_volumeSlider);
    controls->addWidget(m_externalBtn);
    controls->addWidget(closeBtn);
    root->addLayout(controls);

    m_timer = new QTimer(this);
    m_timer->setInterval(200);
    connect(m_timer, &QTimer::timeout, this, &RtpPlayerDialog::updatePosition);
    connect(m_playPauseBtn, &QPushButton::clicked, this, &RtpPlayerDialog::togglePlay);
    connect(m_stopBtn, &QPushButton::clicked, this, &RtpPlayerDialog::stopPlayback);
    connect(m_positionSlider, &QSlider::sliderPressed, this,
            [this]() { m_dragging = true; });
    connect(m_positionSlider, &QSlider::sliderReleased, this, [this]() {
        m_dragging = false;
        seekTo(m_positionSlider->value());
    });
    connect(m_positionSlider, &QSlider::sliderMoved, this, [this](int value) {
        updateTimeLabel(value, m_impl->length);
    });
    connect(m_volumeSlider, &QSlider::valueChanged, this, &RtpPlayerDialog::setVolume);
    connect(m_externalBtn, &QPushButton::clicked, this, &RtpPlayerDialog::openExternal);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);

#ifdef Q_OS_WIN
    const QString vlcDir = findVlcDirectory();
    if (!vlcDir.isEmpty())
        loadVlc(m_impl, vlcDir, m_filePath);

    if (isReady()) {
        m_infoLabel->setText(
            QCoreApplication::translate("Sniff", "%1\n使用 VLC 内核播放；支持暂停、拖动进度、音量调节。").arg(title));
    } else {
        m_infoLabel->setText(
            QCoreApplication::translate("Sniff", "%1\n无法加载内置 VLC 内核：%2").arg(title, m_impl->lastError));
    }
#else
    m_infoLabel->setText(
        QCoreApplication::translate("Sniff", "%1\n当前平台不支持内置 VLC 播放，将使用外部播放器。").arg(title));
#endif

    const bool ready = isReady();
    m_playPauseBtn->setEnabled(ready);
    m_stopBtn->setEnabled(false);
    m_positionSlider->setEnabled(false);
    m_volumeSlider->setEnabled(ready);
}

RtpPlayerDialog::~RtpPlayerDialog()
{
    if (m_timer)
        m_timer->stop();
#ifdef Q_OS_WIN
    if (m_impl)
        m_impl->unload();
#endif
    delete m_impl;
    m_impl = nullptr;
}

bool RtpPlayerDialog::isReady() const
{
#ifdef Q_OS_WIN
    return m_impl && m_impl->instance && m_impl->mediaPlayer;
#else
    return false;
#endif
}

void RtpPlayerDialog::showEvent(QShowEvent *event)
{
    QDialog::showEvent(event);
    if (!m_started && isReady()) {
        m_started = true;
        QTimer::singleShot(0, this, &RtpPlayerDialog::startPlayback);
    }
}

void RtpPlayerDialog::closeEvent(QCloseEvent *event)
{
    stopPlayback();
    QDialog::closeEvent(event);
}

void RtpPlayerDialog::startPlayback()
{
#ifdef Q_OS_WIN
    if (!isReady())
        return;
    m_impl->p_mp_set_hwnd(
        m_impl->mediaPlayer,
        reinterpret_cast<void *>(static_cast<quintptr>(m_videoSurface->winId())));
    if (m_impl->p_audio_set_volume)
        m_impl->p_audio_set_volume(m_impl->mediaPlayer, m_volumeSlider->value());
    const int ret = m_impl->p_mp_play(m_impl->mediaPlayer);
    if (ret != 0) {
        m_infoLabel->setText(
            QCoreApplication::translate("Sniff", "%1\n启动播放失败（VLC 返回 %2）。可尝试“外部播放器”。")
                .arg(m_title)
                .arg(ret));
        return;
    }
    m_errorShown = false;
    m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "暂停"));
    m_playPauseBtn->setEnabled(true);
    m_stopBtn->setEnabled(true);
    m_timer->start();
    QTimer::singleShot(150, this, &RtpPlayerDialog::updatePosition);
#endif
}

void RtpPlayerDialog::togglePlay()
{
#ifdef Q_OS_WIN
    if (!isReady())
        return;
    void *mp = m_impl->mediaPlayer;
    const int state = m_impl->p_mp_get_state(mp);
    if (state == 1 || state == 2 || state == 3) { // Opening / Buffering / Playing
        m_impl->p_mp_set_pause(mp, 1);
    } else if (state == 4) { // Paused
        m_impl->p_mp_set_pause(mp, 0);
    } else {
        m_errorShown = false;
        if (state == 5 || state == 6) // Stopped / Ended
            m_impl->p_mp_set_time(mp, 0);
        if (m_impl->p_mp_play(mp) != 0) {
            m_infoLabel->setText(
                QCoreApplication::translate("Sniff", "%1\n启动播放失败。可尝试“外部播放器”。").arg(m_title));
            return;
        }
        if (!m_timer->isActive())
            m_timer->start();
    }
    QTimer::singleShot(100, this, &RtpPlayerDialog::updatePosition);
#endif
}

void RtpPlayerDialog::stopPlayback()
{
#ifdef Q_OS_WIN
    if (!isReady())
        return;
    m_impl->p_mp_stop(m_impl->mediaPlayer);
    m_timer->stop();
    m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "播放"));
    m_stopBtn->setEnabled(false);
    m_positionSlider->setValue(0);
    updateTimeLabel(0, m_impl->length);
#endif
}

void RtpPlayerDialog::updatePosition()
{
#ifdef Q_OS_WIN
    if (!isReady())
        return;
    void *mp = m_impl->mediaPlayer;
    const int state = m_impl->p_mp_get_state(mp);
    const qint64 length = m_impl->p_mp_get_length(mp);
    const qint64 current = m_impl->p_mp_get_time(mp);
    if (length > 0)
        m_impl->length = length;

    if (length > 0) {
        const int maxMs = int(qMin<qint64>(length, 0x7fffffffLL));
        if (m_positionSlider->maximum() != maxMs)
            m_positionSlider->setRange(0, maxMs);
        m_positionSlider->setEnabled(true);
        if (!m_dragging) {
            m_positionSlider->setValue(
                int(qBound<qint64>(0, current, length)));
            updateTimeLabel(current, length);
        }
    } else {
        updateTimeLabel(current, 0);
    }

    switch (state) {
    case 1: // Opening
    case 2: // Buffering
    case 3: // Playing
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "暂停"));
        m_playPauseBtn->setEnabled(true);
        m_stopBtn->setEnabled(true);
        break;
    case 4: // Paused
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "继续"));
        m_stopBtn->setEnabled(true);
        break;
    case 6: // Ended
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "重播"));
        m_stopBtn->setEnabled(false);
        break;
    case 5: // Stopped
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "播放"));
        m_stopBtn->setEnabled(false);
        break;
    case 7: // Error
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "重播"));
        m_stopBtn->setEnabled(false);
        if (!m_errorShown) {
            m_errorShown = true;
            QString detail;
            if (m_impl->p_errmsg) {
                if (const char *msg = m_impl->p_errmsg())
                    detail = QStringLiteral("：") + QString::fromUtf8(msg);
            }
            m_infoLabel->setText(
                QCoreApplication::translate("Sniff", "%1\n播放失败%2（可能丢包或缺少关键帧）。可尝试“外部播放器”或导出后使用其他播放器。")
                    .arg(m_title, detail));
        }
        break;
    default:
        m_playPauseBtn->setText(QCoreApplication::translate("Sniff", "播放"));
        break;
    }
#endif
}

void RtpPlayerDialog::updateTimeLabel(qint64 ms, qint64 length)
{
    const QString total = length > 0 ? formatTime(length) : QStringLiteral("--:--");
    m_timeLabel->setText(QStringLiteral("%1 / %2").arg(formatTime(ms), total));
}

void RtpPlayerDialog::seekTo(int ms)
{
#ifdef Q_OS_WIN
    if (!isReady() || m_impl->length <= 0)
        return;
    m_impl->p_mp_set_time(m_impl->mediaPlayer, ms);
    updatePosition();
#else
    Q_UNUSED(ms);
#endif
}

void RtpPlayerDialog::setVolume(int volume)
{
#ifdef Q_OS_WIN
    if (!isReady() || !m_impl->p_audio_set_volume)
        return;
    m_impl->p_audio_set_volume(m_impl->mediaPlayer, volume);
#else
    Q_UNUSED(volume);
#endif
}

void RtpPlayerDialog::openExternal()
{
    stopPlayback();
    QString error;
    if (launchExternal(m_filePath, m_title, &error)) {
        m_externalLaunched = true;
    } else {
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "外部播放器"), error);
    }
}

} // namespace media
