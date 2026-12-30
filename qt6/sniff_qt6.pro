QT += core gui widgets sql

TEMPLATE = app
TARGET = sniff_qt6
VERSION = 1.1.0
CONFIG += c++17 release
CONFIG -= debug_and_release

DESTDIR = $$PWD/bin
OBJECTS_DIR = $$PWD/build/obj
MOC_DIR = $$PWD/build/moc
RCC_DIR = $$PWD/build/rcc
UI_DIR = $$PWD/build/ui

include(core.pri)
win32 {
    LIBS += -ldwmapi \
            -ld3d11 -ldxgi -ld3dcompiler -lmfplat -lmfuuid -lmf \
            -lstrmiids -lole32 -luuid
    SOURCES += src/dx11player.cpp
    HEADERS += src/dx11player.h
    RC_FILE = app.rc
}

SOURCES += \
    src/main.cpp \
    src/mainwindow.cpp \
    src/security/securitywindow.cpp \
    src/security/monitor.cpp \
    src/forensics/archive.cpp \
    src/forensics/recorder.cpp \
    src/forensics/window.cpp \
    src/packetmodel.cpp \
    src/captureworker.cpp \
    src/mediaplayer.cpp \
    src/followdialog.cpp

HEADERS += \
    src/mainwindow.h \
    src/workspacewindow.h \
    src/security/securitywindow.h \
    src/security/monitor.h \
    src/forensics/archive.h \
    src/forensics/recorder.h \
    src/forensics/window.h \
    src/packetmodel.h \
    src/captureworker.h \
    src/pktmonsdk.h \
    src/mediaplayer.h \
    src/followdialog.h

RESOURCES += resources.qrc
include(resolver.pri)
SOURCES += src/nlengine/compiler.cpp src/nlengine/inference.cpp
HEADERS += src/nlengine/nlengine.h

CONFIG += lrelease embed_translations
TRANSLATIONS += sniff_en.ts

SOURCES += src/rca/analyzer.cpp src/rca/rcawindow.cpp
HEADERS += src/rca/analyzer.h src/rca/window.h

QT += openglwidgets
SOURCES += src/panorama.cpp
HEADERS += src/panorama.h

HEADERS += src/detailtext.h src/assistantcommand.h
