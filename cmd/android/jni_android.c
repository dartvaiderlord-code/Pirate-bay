#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "_cgo_export.h"

// Pass standard UTF-8 bytes to Go instead of JNI modified UTF-8.
JNIEXPORT jbyteArray JNICALL Java_net_piratebay_app_Core_callNative(
    JNIEnv *env, jclass cls, jint mode, jbyteArray input, jint fd) {
    jsize len = (*env)->GetArrayLength(env, input);
    char *buf = calloc((size_t)len + 1, 1);
    if (!buf) return NULL;
    (*env)->GetByteArrayRegion(env, input, 0, len, (jbyte *)buf);
    char *result = bayNative(mode, buf, fd);
    free(buf);
    jsize count = (jsize)strlen(result);
    jbyteArray out = (*env)->NewByteArray(env, count);
    if (out) (*env)->SetByteArrayRegion(env, out, 0, count, (jbyte *)result);
    free(result);
    return out;
}
