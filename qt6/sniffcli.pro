# Console CLI exposing the core parsing engine as JSON subcommands.
# Used by the Python MCP server in ../mcp (see mcp/README.md).
QT = core
CONFIG += console c++17 release
CONFIG -= app_bundle
TEMPLATE = app
TARGET = sniffcli
DESTDIR = $$PWD/bin
include(core.pri)
SOURCES += src/cli/main.cpp
