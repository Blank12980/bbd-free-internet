package org.bootfi.android.nativebridge

/**
 * Callback interface invoked from the Rust native core across JNI.
 * Method signatures are preserved in proguard-rules.pro.
 */
interface NativeCallbacks {
    fun protectSocket(fd: Int): Boolean
    fun getConnectionOwnerUid(
        protocol: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int

    fun getPackageForUid(uid: Int): String

    fun onEngineEvent(eventJson: String)
}

/**
 * Thin JNI wrapper around `libbootfi_jni.so`.
 */
object NativeEngine {
    init {
        System.loadLibrary("bootfi_jni")
    }

    external fun nativeValidateConfig(configJson: String, ownPackage: String): String

    external fun nativePreviewRoute(sessionId: Long, requestJson: String): String

    external fun nativeStartSession(
        tunFd: Int,
        configJson: String,
        secretsJson: String,
        ownPackage: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeUpdatePolicy(
        sessionId: Long,
        configJson: String,
        secretsJson: String,
        ownPackage: String,
    ): String

    external fun nativeNotifyNetworkChange(sessionId: Long, networkJson: String): Boolean

    external fun nativeStopSession(sessionId: Long): Boolean

    external fun nativeGetStatus(sessionId: Long): String

    external fun nativeExportDiagnostics(sessionId: Long): String

    external fun nativeExportPcap(sessionId: Long): ByteArray?

    external fun nativeProbeNode(
        nodeJson: String,
        secretsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeRunDiagnostics(
        requestJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeRunDiagnosticsWithSecrets(
        requestJson: String,
        secretsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeCancelDiagnostics()

    external fun nativeRegisterWarpAccount(callbacks: NativeCallbacks): String

    external fun nativeVerifySignedBootstrap(
        payloadUtf8: String,
        signatureHex: String,
        pubkeyHex: String,
    ): Boolean
}
