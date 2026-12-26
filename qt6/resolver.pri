QT += network
HEADERS += $$PWD/src/processresolver.h
SOURCES += $$PWD/src/processresolver.cpp
win32 {
    SOURCES += $$PWD/src/processresolver_win.cpp
    LIBS += -liphlpapi
}
linux: SOURCES += $$PWD/src/processresolver_linux.cpp
