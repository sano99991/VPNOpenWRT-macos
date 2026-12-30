#include "androidbridge.h"

#include <QJniEnvironment>

namespace vpn {
namespace androidbridge {
namespace {

constexpr const char* kBridge = "org/vpnopenwrt/qt/VpnBridge";

QString takeException(QJniEnvironment& env)
{
    if (!env.checkAndClearExceptions())
        return {};
    jthrowable throwable = env->ExceptionOccurred();
    if (!throwable)
        return QStringLiteral("Android exception");
    jclass throwableClass = env->GetObjectClass(throwable);
    jmethodID getMessage = env->GetMethodID(throwableClass, "getMessage", "()Ljava/lang/String;");
    QString message;
    if (getMessage) {
        jstring jmessage = static_cast<jstring>(env->CallObjectMethod(throwable, getMessage));
        if (jmessage) {
            const char* chars = env->GetStringUTFChars(jmessage, nullptr);
            if (chars) {
                message = QString::fromUtf8(chars);
                env->ReleaseStringUTFChars(jmessage, chars);
            }
            env->DeleteLocalRef(jmessage);
        }
    }
    env->DeleteLocalRef(throwableClass);
    env->DeleteLocalRef(throwable);
    return message.isEmpty() ? QStringLiteral("Android exception") : message;
}

QString toString(QJniEnvironment& env, jstring value)
{
    if (!value)
        return {};
    const char* chars = env->GetStringUTFChars(value, nullptr);
    if (!chars)
        return {};
    const QString result = QString::fromUtf8(chars);
    env->ReleaseStringUTFChars(value, chars);
    return result;
}

QString callString(QJniEnvironment& env, jclass clazz, const char* method,
                   const char* signature, const QString& arg = {})
{
    jmethodID id = env->GetStaticMethodID(clazz, method, signature);
    if (!id) {
        takeException(env);
        return QStringLiteral("JNI method %1 not found").arg(method);
    }
    jstring result = nullptr;
    if (arg.isNull()) {
        result = static_cast<jstring>(env->CallStaticObjectMethod(clazz, id));
    } else {
        const QByteArray utf8 = arg.toUtf8();
        jstring jarg = env->NewStringUTF(utf8.constData());
        result = static_cast<jstring>(env->CallStaticObjectMethod(clazz, id, jarg));
        env->DeleteLocalRef(jarg);
    }
    const QString error = takeException(env);
    if (!error.isEmpty())
        return error;
    const QString text = toString(env, result);
    if (result)
        env->DeleteLocalRef(result);
    return text;
}

QByteArray callBytes(QJniEnvironment& env, jclass clazz, const QByteArray& input,
                     const char* method, QString* error)
{
    jmethodID id = env->GetStaticMethodID(clazz, method, "([B)[B");
    if (!id) {
        takeException(env);
        if (error)
            *error = QStringLiteral("JNI method %1 not found").arg(method);
        return {};
    }
    jbyteArray jinput = env->NewByteArray(static_cast<jsize>(input.size()));
    if (!jinput)
        return {};
    if (!input.isEmpty())
        env->SetByteArrayRegion(jinput, 0, static_cast<jsize>(input.size()),
                                reinterpret_cast<const jbyte*>(input.constData()));
    jbyteArray joutput = static_cast<jbyteArray>(env->CallStaticObjectMethod(clazz, id, jinput));
    env->DeleteLocalRef(jinput);
    const QString exception = takeException(env);
    if (!exception.isEmpty()) {
        if (error)
            *error = exception;
        return {};
    }
    if (!joutput) {
        if (error)
            *error = QStringLiteral("Android keystore returned no data");
        return {};
    }
    const jsize size = env->GetArrayLength(joutput);
    QByteArray output(static_cast<qsizetype>(size), Qt::Uninitialized);
    if (size > 0)
        env->GetByteArrayRegion(joutput, 0, size, reinterpret_cast<jbyte*>(output.data()));
    env->DeleteLocalRef(joutput);
    return output;
}

} // namespace

QByteArray encryptSecret(const QByteArray& plain, QString* error)
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return {};
    const QByteArray result = callBytes(env, clazz, plain, "encryptSecret", error);
    env->DeleteLocalRef(clazz);
    return result;
}

QByteArray decryptSecret(const QByteArray& blob, QString* error)
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return {};
    const QByteArray result = callBytes(env, clazz, blob, "decryptSecret", error);
    env->DeleteLocalRef(clazz);
    return result;
}

QString startVpn(const QString& configJson, const QString& configPath)
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return QStringLiteral("VpnBridge class not found");
    jmethodID id = env->GetStaticMethodID(
        clazz, "startVpn", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
    if (!id) {
        env->DeleteLocalRef(clazz);
        return QStringLiteral("VpnBridge.startVpn not found");
    }
    const QByteArray jsonUtf8 = configJson.toUtf8();
    const QByteArray pathUtf8 = configPath.toUtf8();
    jstring jconfig = env->NewStringUTF(jsonUtf8.constData());
    jstring jpath = env->NewStringUTF(pathUtf8.constData());
    jstring result = static_cast<jstring>(env->CallStaticObjectMethod(clazz, id, jconfig, jpath));
    const QString error = takeException(env);
    const QString text = error.isEmpty() ? toString(env, result) : error;
    if (result)
        env->DeleteLocalRef(result);
    env->DeleteLocalRef(jconfig);
    env->DeleteLocalRef(jpath);
    env->DeleteLocalRef(clazz);
    return text;
}

void stopVpn()
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return;
    jmethodID id = env->GetStaticMethodID(clazz, "stopVpn", "()V");
    if (id)
        env->CallStaticVoidMethod(clazz, id);
    takeException(env);
    env->DeleteLocalRef(clazz);
}

QString vpnStatus()
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return QStringLiteral("unavailable");
    const QString result = callString(env, clazz, "vpnStatus", "()Ljava/lang/String;");
    env->DeleteLocalRef(clazz);
    return result;
}

QString deviceId()
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return {};
    const QString result = callString(env, clazz, "deviceId", "()Ljava/lang/String;");
    env->DeleteLocalRef(clazz);
    return result;
}

QString osVersion()
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return {};
    const QString result = callString(env, clazz, "osVersion", "()Ljava/lang/String;");
    env->DeleteLocalRef(clazz);
    return result;
}

QString appFilesDir()
{
    QJniEnvironment env;
    jclass clazz = env.findClass(kBridge);
    if (!clazz)
        return {};
    const QString result = callString(env, clazz, "appFilesDir", "()Ljava/lang/String;");
    env->DeleteLocalRef(clazz);
    return result;
}

} // namespace androidbridge
} // namespace vpn
