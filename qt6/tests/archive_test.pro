QT = core gui widgets sql network
CONFIG += console c++17
CONFIG -= debug_and_release
include(../core.pri)
SOURCES += archive_test.cpp ../src/forensics/archive.cpp ../src/forensics/window.cpp ../src/forensics/recorder.cpp
HEADERS += ../src/forensics/recorder.h
