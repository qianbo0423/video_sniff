QT += core gui widgets network

TEMPLATE = app
TARGET = wdguard
VERSION = 1.0.0
CONFIG += c++17 release
CONFIG -= debug_and_release

DESTDIR = $$PWD/bin
OBJECTS_DIR = $$PWD/build/obj
MOC_DIR = $$PWD/build/moc
RCC_DIR = $$PWD/build/rcc

INCLUDEPATH += $$PWD/src

win32 {
    RC_FILE = app.rc
    LIBS += -lws2_32 -ldwmapi
}

*-g++|*-clang {
    QMAKE_CXXFLAGS += -finput-charset=UTF-8 -fexec-charset=UTF-8
}

WDBIN = $$PWD/../wddivert-sdk/WinDivert-2.2.2-A/x64
QMAKE_POST_LINK += $$quote(cp $$WDBIN/WinDivert.dll $$WDBIN/WinDivert64.sys $$DESTDIR)

SOURCES += \
    src/main.cpp \
    src/mainwindow.cpp \
    src/redirectworker.cpp \
    src/rulesstore.cpp \
    src/windivert.cpp

HEADERS += \
    src/mainwindow.h \
    src/redirectworker.h \
    src/rulesstore.h \
    src/windivert.h
