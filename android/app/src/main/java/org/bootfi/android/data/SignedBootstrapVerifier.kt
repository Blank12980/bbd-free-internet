package org.bootfi.android.data

import org.bootfi.android.nativebridge.NativeEngine

/**
 * Verifies Ed25519-signed bootstrap payloads (`CenPush` / UnifiedPush) via the Rust `ring` JNI
 * helper so verification works identically on Android API 29+ (where JCA Ed25519 is unavailable).
 */
object SignedBootstrapVerifier {
    const val MAX_BOOTSTRAP_PAYLOAD_BYTES: Int = 64 * 1024

    const val UNIFIED_PUSH_DOMAIN: String = "bootfi.unifiedpush.bootstrap/v2"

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

    /**
     * Domain-separated Ed25519 verification with expiry and monotonic anti-replay `seq`.
     * Returns the verified `seq` (> [lastSeq]) when valid and unexpired, or `null` otherwise.
     */
    fun verifyV2(
        domain: String,
        payloadUtf8: String,
        signatureHex: String,
        pinnedPubkeysHex: List<String>,
        nowMs: Long,
        lastSeq: Long,
        nativeVerifierV2: (String, String, String, String, Long, Long) -> Long = { d, p, s, k, n, l ->
            NativeEngine.nativeVerifySignedBootstrapV2(d, p, s, k, n, l)
        },
    ): Long? {
        if (domain.isEmpty() ||
            '\u0000' in domain ||
            nowMs < 0L ||
            lastSeq < 0L ||
            payloadUtf8.isEmpty() ||
            payloadUtf8.toByteArray(Charsets.UTF_8).size > MAX_BOOTSTRAP_PAYLOAD_BYTES
        ) {
            return null
        }
        val cleanSig = signatureHex.trim()
        if (cleanSig.length != 128 || !cleanSig.all { it.isHexDigit() }) {
            return null
        }
        for (pk in pinnedPubkeysHex) {
            val cleanPk = pk.trim()
            if (cleanPk.length != 64 || !cleanPk.all { it.isHexDigit() }) continue
            val seq = runCatching {
                nativeVerifierV2(domain, payloadUtf8, cleanSig, cleanPk, nowMs, lastSeq)
            }.getOrDefault(-1L)
            if (seq > lastSeq) return seq
        }
        return null
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
