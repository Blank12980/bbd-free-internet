package org.bootfi.android.data

import org.bootfi.android.nativebridge.NativeEngine

/**
 * Verifies Ed25519-signed bootstrap payloads (`CenPush` / UnifiedPush) via the Rust `ring` JNI
 * helper so verification works identically on Android API 29+ (where JCA Ed25519 is unavailable).
 */
object SignedBootstrapVerifier {
    const val MAX_BOOTSTRAP_PAYLOAD_BYTES: Int = 64 * 1024

    fun verify(
        payloadUtf8: String,
        signatureHex: String,
        pinnedPubkeysHex: List<String>,
        nativeVerifier: (String, String, String) -> Boolean = { p, s, k ->
            NativeEngine.nativeVerifySignedBootstrap(p, s, k)
        },
    ): Boolean {
        if (payloadUtf8.isEmpty() || payloadUtf8.toByteArray(Charsets.UTF_8).size > MAX_BOOTSTRAP_PAYLOAD_BYTES) {
            return false
        }
        val cleanSig = signatureHex.trim()
        if (cleanSig.length != 128 || !cleanSig.all { it.isHexDigit() }) {
            return false
        }
        for (pk in pinnedPubkeysHex) {
            val cleanPk = pk.trim()
            if (cleanPk.length != 64 || !cleanPk.all { it.isHexDigit() }) continue
            val ok = runCatching { nativeVerifier(payloadUtf8, cleanSig, cleanPk) }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
