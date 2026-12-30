INCLUDEPATH += $$PWD

HEADERS += \
    $$PWD/appstate.h \
    $$PWD/autostart.h \
    $$PWD/connectionimport.h \
    $$PWD/domain.h \
    $$PWD/errors.h \
    $$PWD/ipaddress.h \
    $$PWD/lists.h \
    $$PWD/localnetworkfix.h \
    $$PWD/logger.h \
    $$PWD/model.h \
    $$PWD/networkdetect.h \
    $$PWD/paths.h \
    $$PWD/profileio.h \
    $$PWD/ruleengine.h \
    $$PWD/secretstore.h \
    $$PWD/selfdiag.h \
    $$PWD/singboxconfig.h \
    $$PWD/singleinstance.h \
    $$PWD/sitesettings.h \
    $$PWD/subscriptioncompat.h

SOURCES += \
    $$PWD/appstate.cpp \
    $$PWD/connectionimport.cpp \
    $$PWD/lists.cpp \
    $$PWD/logger.cpp \
    $$PWD/model.cpp \
    $$PWD/networkdetect.cpp \
    $$PWD/paths.cpp \
    $$PWD/profileio.cpp \
    $$PWD/ruleengine.cpp \
    $$PWD/singboxconfig.cpp \
    $$PWD/sitesettings.cpp \
    $$PWD/subscriptioncompat.cpp

win32 {
    SOURCES += \
        $$PWD/autostart.cpp \
        $$PWD/domain.cpp \
        $$PWD/ipaddress.cpp \
        $$PWD/localnetworkfix.cpp \
        $$PWD/secretstore.cpp \
        $$PWD/selfdiag.cpp \
        $$PWD/singleinstance.cpp
    LIBS += -lcrypt32 -lws2_32 -ladvapi32 -liphlpapi -lpsapi
} else: android {
    INCLUDEPATH += $$PWD/platform/android
    SOURCES += \
        $$PWD/platform/android/autostart_android.cpp \
        $$PWD/platform/android/domain_android.cpp \
        $$PWD/platform/android/ipaddress_android.cpp \
        $$PWD/platform/android/localnetworkfix_android.cpp \
        $$PWD/platform/android/secretstore_android.cpp \
        $$PWD/platform/android/selfdiag_android.cpp \
        $$PWD/platform/android/singleinstance_android.cpp \
        $$PWD/platform/android/androidbridge.cpp
    HEADERS += $$PWD/platform/android/androidbridge.h
} else: mac {
    INCLUDEPATH += $$PWD/platform/macos
    SOURCES += \
        $$PWD/platform/macos/autostart_macos.cpp \
        $$PWD/platform/macos/domain_macos.cpp \
        $$PWD/platform/macos/ipaddress_macos.cpp \
        $$PWD/platform/macos/localnetworkfix_macos.cpp \
        $$PWD/platform/macos/secretstore_macos.cpp \
        $$PWD/platform/macos/selfdiag_macos.cpp \
        $$PWD/platform/macos/singleinstance_macos.cpp
    LIBS += -framework Security -framework CoreFoundation
} else {
    error(VPNOpenWRT supports win32, android and macOS targets only)
}
