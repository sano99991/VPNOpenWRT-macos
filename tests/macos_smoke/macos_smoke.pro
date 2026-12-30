QT += core network
CONFIG += console c++20 release
CONFIG -= app_bundle
QMAKE_CXXFLAGS += -Wno-implicit-function-declaration
TEMPLATE = app
TARGET = macos_smoke
DESTDIR = .

include(../../src/core/core.pri)

INCLUDEPATH += ../../src/app
HEADERS += ../../src/app/coreprocess.h
SOURCES += \
    ../../src/app/coreprocess.cpp \
    main.cpp
