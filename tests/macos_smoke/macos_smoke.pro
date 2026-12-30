QT += core network
CONFIG += console c++20 release
CONFIG -= app_bundle
TEMPLATE = app
TARGET = macos_smoke
DESTDIR = .

include(../../src/core/core.pri)

INCLUDEPATH += ../../src/app
HEADERS += ../../src/app/coreprocess.h
SOURCES += \
    ../../src/app/coreprocess.cpp \
    ../../src/core/logger.cpp \
    main.cpp
