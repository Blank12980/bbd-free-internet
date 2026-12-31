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

internal fun loadNativeEngineLibrary(loader: (String) -> Unit = System::loadLibrary) {
    loader("bootfi_jni")
}

/**
 * Thin JNI wrapper around `libbootfi_jni.so`.
 */
object NativeEngine {
    init {
        loadNativeEngineLibrary()
    }

    external fun nativeValidateConfig(configJson: String, ownPackage: String): String

    external fun nativeValidateConfigWithTrustedPlugins(
        configJson: String,
        ownPackage: String,
        trustedPluginIdsJson: String,
    ): String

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

    external fun nativeNotifyPowerState(
        sessionId: Long,
        screenOff: Boolean,
        deviceIdle: Boolean,
        powerSaveOs: Boolean,
    ): Boolean

    external fun nativeStopSession(sessionId: Long): Boolean

    external fun nativeGetStatus(sessionId: Long): String

    external fun nativeExportDiagnostics(sessionId: Long): String

    external fun nativeExportPcap(sessionId: Long): ByteArray?

    external fun nativeSetSiteTrackingEnabled(sessionId: Long, enabled: Boolean): Boolean

    external fun nativeDrainSiteVisits(sessionId: Long): String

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

    external fun nativeHttpRequest(
        requestJson: String,
        profileJson: String,
        secretsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeVerifySignedBootstrap(
        payloadUtf8: String,
        signatureHex: String,
        pubkeyHex: String,
    ): Boolean

    external fun nativeVerifySignedBootstrapV2(
        domain: String,
        payloadUtf8: String,
        signatureHex: String,
        pubkeyHex: String,
        nowMs: Long,
        lastSeq: Long,
    ): Long

    external fun nativeStartSessionWithPlugins(
        tunFd: Int,
        configJson: String,
        secretsJson: String,
        pluginsJson: String,
        ownPackage: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeUpdatePolicyWithPlugins(
        sessionId: Long,
        configJson: String,
        secretsJson: String,
        pluginsJson: String,
        ownPackage: String,
    ): String

    external fun nativeProbeNodeWithPlugins(
        nodeJson: String,
        secretsJson: String,
        pluginsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeRunDiagnosticsWithPlugins(
        requestJson: String,
        secretsJson: String,
        pluginsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeInspectPluginBundle(
        bundleJson: String,
        trustPolicyJson: String,
    ): String

    external fun nativeProbePlugin(
        pluginId: String,
        configJson: String,
        secretsJson: String,
        pluginsJson: String,
        callbacks: NativeCallbacks,
    ): String

    external fun nativeParseSubscriptionWithPlugins(
        rawContent: String,
        sourceUrl: String,
        pluginsJson: String,
    ): String
}
