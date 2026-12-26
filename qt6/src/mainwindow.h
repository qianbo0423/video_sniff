#pragma once

#include <QMainWindow>
#include <QModelIndex>
#include <QVector>

#include "packetcore.h"
#include "packetmodel.h"
#include "captureworker.h"


class QComboBox;
class QCheckBox;
class QEvent;
class QFrame;
class QLineEdit;
class QLabel;
class QPushButton;
class QTableView;
class QTreeWidget;
class QPlainTextEdit;
class QCloseEvent;
class CaptureWorker;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;
    void showEvent(QShowEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private slots:
    void onRefreshDevices();
    void onStart();
    void onStop();
    void onSave();
    void onOpen();
    void onMediaStreams();
    void onTableContextMenu(const QPoint &pos);
    void onCurrentRowChanged(const QModelIndex &current, const QModelIndex &previous);
    void onCaptureBatch(const QVector<PacketRecord> &batch, const PktCount &stats);
    void onWorkerFinished();

private:
    struct DeviceItem {
        QString name;
        QString description;
    };

    void setupUi();
    void setupStyle();
    void loadDevices();
    void updateFilterPlaceholder();
    void onBackendChanged();
    CaptureBackend currentBackend() const;
    QString composeCaptureFilter(const QString &user) const;
    void updateStats();
    void updateEmptyHint();
    void updateActionState();
    void applyFilter(PacketModel::Filter filter);
    void updateFilterUi();
    void updateCountLabel();
    void showRecord(int row);

    QComboBox *m_backendCombo = nullptr;
    QComboBox *m_deviceCombo = nullptr;
    QLineEdit *m_filterEdit = nullptr;
    QWidget *m_noiseBar = nullptr;
    QVector<QCheckBox *> m_noiseChecks;
    QPushButton *m_refreshBtn = nullptr;
    QPushButton *m_startBtn = nullptr;
    QPushButton *m_stopBtn = nullptr;
    QPushButton *m_saveBtn = nullptr;
    QPushButton *m_openBtn = nullptr;
    QPushButton *m_mediaBtn = nullptr;
    QTableView *m_table = nullptr;
    PacketModel *m_model = nullptr;
    QTreeWidget *m_detailTree = nullptr;
    QPlainTextEdit *m_hexView = nullptr;

    QLabel *m_lblTcp = nullptr;
    QLabel *m_lblUdp = nullptr;
    QLabel *m_lblHttp = nullptr;
    QLabel *m_lblHttps = nullptr;
    QLabel *m_lblIcmp = nullptr;
    QLabel *m_lblIcmp6 = nullptr;
    QLabel *m_lblArp = nullptr;
    QLabel *m_lblIpv4 = nullptr;
    QLabel *m_lblIpv6 = nullptr;
    QLabel *m_lblOther = nullptr;
    QLabel *m_lblSum = nullptr;
    QLabel *m_lblRtp = nullptr;
    QLabel *m_lblRtcp = nullptr;
    QLabel *m_lblRtsp = nullptr;
    QLabel *m_lblSip = nullptr;
    QLabel *m_lblOnvif = nullptr;
    QLabel *m_lblSoap = nullptr;
    QLabel *m_lblMiracast = nullptr;
    QLabel *m_lblDlna = nullptr;
    QLabel *m_lblSnmp = nullptr;

    QLabel *m_statusState = nullptr;
    QLabel *m_emptyHint = nullptr;
    QLabel *m_statusCount = nullptr;
    QPushButton *m_showAll = nullptr;
    QLabel *m_statusFilter = nullptr;
    QLabel *m_statusFile = nullptr;

    QVector<QFrame *> m_filterCards;

    QVector<DeviceItem> m_devices;
    QString m_lastDeviceDescription;
    CaptureWorker *m_worker = nullptr;
    QString m_currentFile;
    bool m_closing = false;
    PktCount m_stats;
};
