QT += core gui widgets

TEMPLATE = app
TARGET = sniff_qt6
VERSION = 1.0.0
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
    src/packetmodel.cpp \
    src/captureworker.cpp \
    src/mediaplayer.cpp \
    src/followdialog.cpp

HEADERS += \
    src/mainwindow.h \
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
