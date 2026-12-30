QT += core gui widgets network

CONFIG += c++20 release warn_on
CONFIG -= debug_and_release debug
TEMPLATE = app
TARGET = VPNOpenWRT
DESTDIR = $$PWD/bin

isEmpty(PREFIX): PREFIX = /usr/local

INCLUDEPATH += $$PWD/src/app
include($$PWD/src/core/core.pri)

HEADERS += \
    src/app/coreprocess.h \
    src/app/dialogs.h \
    src/app/i18n.h \
    src/app/icons.h \
    src/app/latencyprobe.h \
    src/app/mainwindow.h

SOURCES += \
    src/app/coreprocess.cpp \
    src/app/dialogs.cpp \
    src/app/i18n.cpp \
    src/app/icons.cpp \
    src/app/latencyprobe.cpp \
    src/app/main.cpp \
    src/app/mainwindow.cpp

RESOURCES += resources/defaults.qrc

win32: LIBS += -lshell32 -luser32

win32: RC_ICONS += packaging/sfx/app.ico

mac {
    CONFIG += app_bundle
    QMAKE_MACOSX_DEPLOYMENT_TARGET = 11.0
    # Newer macOS SDKs (Xcode 26/27) enable -Werror=implicit-function-declaration,
    # which trips over Qt 6.8's internal __yield() declaration.
    QMAKE_CXXFLAGS += -Wno-implicit-function-declaration
    # AGL was removed from the macOS 26 SDK; QtWidgets does not need it directly.
    LIBS -= -framework AGL
    ICON = $$PWD/packaging/macos/VPNOpenWRT.icns
    QMAKE_INFO_PLIST = $$PWD/packaging/macos/Info.plist
}

win32-g++: QMAKE_CXXFLAGS += -Wall -Wextra

android {
    QT += core gui widgets network
    CONFIG += c++20 release
    ANDROID_PACKAGE_SOURCE_DIR = $$PWD/android
    ANDROID_MIN_SDK_VERSION = 26
    ANDROID_TARGET_SDK_VERSION = 34
    ANDROID_VERSION_CODE = 1
    ANDROID_VERSION_NAME = 1.0.0
    ANDROID_ABIS = arm64-v8a
    DESTDIR = $$PWD/bin/android
}
