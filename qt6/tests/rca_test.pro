QT = core gui widgets
CONFIG += console c++17
CONFIG -= debug_and_release
INCLUDEPATH += ../src
SOURCES += rca_test.cpp ../src/rca/analyzer.cpp ../src/rca/rcawindow.cpp ../src/followstream.cpp
