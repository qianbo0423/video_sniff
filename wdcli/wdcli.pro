# wdcli - WinDivert-based packet capture / impairment console tool.
# Standalone: does not modify or depend on the GUI app or sniffcli.
# Shares no code with them; output pcapng files are readable by both.
QT =
CONFIG += console c++17 release
CONFIG -= app_bundle
TEMPLATE = app
TARGET = wdcli
DESTDIR = $$PWD/bin
WDSRC = $$PWD/../wddivert-sdk/WinDivert-2.2.2-A
QMAKE_CXXFLAGS += -finput-charset=UTF-8 -fexec-charset=UTF-8
SOURCES += main.cpp
# Deploy the (officially signed) WinDivert driver + DLL next to the exe.
QMAKE_POST_LINK += $$quote(cp $$WDSRC/x64/WinDivert.dll $$WDSRC/x64/WinDivert64.sys $$DESTDIR)
