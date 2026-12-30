QT = core gui widgets network
CONFIG += console c++17
CONFIG -= debug_and_release
include(../core.pri)
SOURCES += security_test.cpp ../src/security/monitor.cpp ../src/security/securitywindow.cpp \
           ../src/packetmodel.cpp ../src/nlengine/compiler.cpp ../src/nlengine/inference.cpp
HEADERS += ../src/packetmodel.h
