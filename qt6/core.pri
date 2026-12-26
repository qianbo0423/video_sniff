INCLUDEPATH += $$PWD/src
win32 {
    INCLUDEPATH += $$PWD/../Include
    # wpcap.dll is resolved at runtime via src/pcapdyn.cpp so the executable
    # can start without Npcap installed; do not link wpcap.lib here.
    LIBS += -lws2_32
}
unix: LIBS += -lpcap
*-g++|*-clang: QMAKE_CXXFLAGS += -finput-charset=UTF-8 -fexec-charset=UTF-8

SOURCES += $$PWD/src/packetcore.cpp $$PWD/src/services/rtspsession.cpp
SOURCES += $$PWD/src/protocols_util.cpp
SOURCES += $$PWD/src/rtpproto.cpp
SOURCES += $$PWD/src/signaling.cpp
SOURCES += $$PWD/src/onvif.cpp $$PWD/src/soap.cpp
SOURCES += $$PWD/src/dlna.cpp
SOURCES += $$PWD/src/tlsproto.cpp
SOURCES += $$PWD/src/snmp.cpp
SOURCES += $$PWD/src/mediastream.cpp
SOURCES += $$PWD/src/followstream.cpp
SOURCES += $$PWD/src/pcapio.cpp
win32: SOURCES += $$PWD/src/pcapdyn.cpp
HEADERS += $$PWD/src/packetcore.h
HEADERS += $$PWD/src/protocols.h
HEADERS += $$PWD/src/mediastream.h
HEADERS += $$PWD/src/followstream.h
HEADERS += $$PWD/src/pcapio.h
HEADERS += $$PWD/src/pcapdyn.h

RESOURCES += $$PWD/protocols.qrc
HEADERS += $$PWD/src/services/protocolcatalog.h
SOURCES += $$PWD/src/services/protocolcatalog.cpp $$PWD/src/services/mediasession.cpp
HEADERS += $$PWD/src/services/mediasession.h
