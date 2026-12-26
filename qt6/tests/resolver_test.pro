QT = core network
CONFIG += console c++17
CONFIG -= debug_and_release
INCLUDEPATH += ../src
SOURCES += resolver_test.cpp
include(../resolver.pri)
win32: LIBS += -lws2_32
