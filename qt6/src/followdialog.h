#pragma once

#include <QDialog>

#include "followstream.h"

class QComboBox;
class QLabel;
class QTextEdit;

class FollowStreamDialog : public QDialog
{
    Q_OBJECT
public:
    explicit FollowStreamDialog(const follow::Stream &stream, QWidget *parent = nullptr);

private slots:
    void refresh();
    void copyContent();
    void saveContent();

private:
    QString currentText() const;

    follow::Stream m_stream;
    QLabel *m_infoLabel = nullptr;
    QComboBox *m_directionCombo = nullptr;
    QComboBox *m_modeCombo = nullptr;
    QTextEdit *m_view = nullptr;
};
