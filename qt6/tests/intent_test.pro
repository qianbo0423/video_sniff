QT = core gui
CONFIG += console c++17
CONFIG -= debug_and_release
INCLUDEPATH += ../src
RESOURCES += ../resources.qrc
SOURCES += intent_test.cpp ../src/nlengine/inference.cpp ../src/nlengine/compiler.cpp ../src/packetmodel.cpp
HEADERS += ../src/packetmodel.h
include(../core.pri)
