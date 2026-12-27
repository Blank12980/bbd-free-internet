package org.bootfi.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.SignedBootstrapVerifier
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure FOSS UnifiedPush receiver (`CenPush` pattern — zero Google Play Services).
 *
 * Security invariants:
 * - Strictly gated by user opt-in `allowUnifiedPushBootstrap` stored in app prefs.
 * - Rejects unsigned, oversized (> 64 KiB), malformed UTF-8, expired, replayed, or unpinned
 *   payloads via domain-separated Rust `ring` Ed25519 JNI (`verifyV2`).
 * - Offloads parsing/crypto off the main thread via `goAsync()` with a single-flight flood guard.
 * - Never auto-activates nodes or leaks traffic; only caches verified bootstrap JSON.
 */
class UnifiedPushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action !in SUPPORTED_ACTIONS) return
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_ENABLED, false)) return
        val expectedToken = prefs.getString(KEY_REG_TOKEN, null)
        val providedToken = intent.getStringExtra(EXTRA_TOKEN)
        if (!isValidToken(expectedToken, providedToken)) return

        when (action) {
            ACTION_NEW_ENDPOINT -> {
                val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)?.trim().orEmpty()
                if (endpoint.isNotEmpty() && endpoint.length <= MAX_ENDPOINT_LEN && endpoint.startsWith("https://", ignoreCase = true)) {
                    prefs.edit()
                        .putString(KEY_ENDPOINT, endpoint)
                        .putString(KEY_REGISTRATION_STATUS, "registered")
                        .apply()
                }
            }
            ACTION_REGISTRATION_FAILED -> {
                val reason = intent.getStringExtra(EXTRA_MESSAGE)
                    ?.trim()
                    ?.take(MAX_STATUS_REASON_LEN)
                    ?.ifEmpty { "registration_failed" }
                    ?: "registration_failed"
                prefs.edit()
                    .putString(KEY_REGISTRATION_STATUS, "failed:$reason")
                    .apply()
            }
            ACTION_UNREGISTERED -> {
                prefs.edit()
                    .remove(KEY_ENDPOINT)
                    .putString(KEY_REGISTRATION_STATUS, "unregistered")
                    .apply()
            }
            ACTION_MESSAGE -> {
                if (!messageInFlight.compareAndSet(false, true)) return
                val pending = goAsync()
                val rawBytes = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE)
                    ?: intent.getStringExtra(EXTRA_MESSAGE)?.toByteArray(Charsets.UTF_8)
                val appContext = context.applicationContext
                worker.execute {
                    try {
                        processMessage(appContext, rawBytes)
                    } finally {
                        messageInFlight.set(false)
                        pending.finish()
                    }
                }
            }
        }
    }

    private fun processMessage(context: Context, rawBytes: ByteArray?) {
        if (rawBytes == null ||
            rawBytes.isEmpty() ||
            rawBytes.size > SignedBootstrapVerifier.MAX_BOOTSTRAP_PAYLOAD_BYTES
        ) {
            return
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_ENABLED, false)) return

        val pinnedCsv = prefs.getString(KEY_PINNED_PUBKEYS_CSV, "").orEmpty()
        val pinnedKeys = pinnedCsv.split(',').map { it.trim() }.filter { it.length == 64 }
        if (pinnedKeys.isEmpty()) return

        val envelopeText = decodeUtf8Strict(rawBytes) ?: return
        val (payload, sigHex) = runCatching {
            val obj = BootfiJson.parseToJsonElement(envelopeText).jsonObject
            val pElem = obj["payload"]?.jsonPrimitive?.takeIf { it.isString } ?: return
            val sElem = obj["signature_hex"]?.jsonPrimitive?.takeIf { it.isString } ?: return
            pElem.content to sElem.content
        }.getOrNull() ?: return

        val nowMs = System.currentTimeMillis()
        val lastSeq = prefs.getLong(KEY_LAST_VERIFIED_SEQ, 0L).coerceAtLeast(0L)
        val verifiedSeq = SignedBootstrapVerifier.verifyV2(
            domain = SignedBootstrapVerifier.UNIFIED_PUSH_DOMAIN,
            payloadUtf8 = payload,
            signatureHex = sigHex,
            pinnedPubkeysHex = pinnedKeys,
            nowMs = nowMs,
            lastSeq = lastSeq,
        ) ?: return

        prefs.edit()
            .putString(KEY_LAST_VERIFIED_PAYLOAD, payload)
            .putLong(KEY_LAST_VERIFIED_SEQ, verifiedSeq)
            .putLong(KEY_LAST_VERIFIED_AT_MS, nowMs)
            .apply()
    }

    companion object {
        const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
        const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
        const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
        const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        const val EXTRA_ENDPOINT = "endpoint"
        const val EXTRA_TOKEN = "token"
        const val PREFS_NAME = "bootfi_unifiedpush_bootstrap"
        const val KEY_ENABLED = "enabled"
        const val KEY_REG_TOKEN = "registration_token"
        const val KEY_PINNED_PUBKEYS_CSV = "pinned_pubkeys_csv"
        const val KEY_ENDPOINT = "registered_endpoint"
        const val KEY_REGISTRATION_STATUS = "registration_status"
        const val KEY_LAST_VERIFIED_PAYLOAD = "last_verified_payload"
        const val KEY_LAST_VERIFIED_SEQ = "last_verified_seq"
        const val KEY_LAST_VERIFIED_AT_MS = "last_verified_at_ms"

        private const val MAX_ENDPOINT_LEN = 2048
        private const val MAX_STATUS_REASON_LEN = 128

        private val SUPPORTED_ACTIONS = setOf(
            ACTION_MESSAGE,
            ACTION_NEW_ENDPOINT,
            ACTION_REGISTRATION_FAILED,
            ACTION_UNREGISTERED,
        )
        private val messageInFlight = AtomicBoolean(false)
        private val worker = Executors.newSingleThreadExecutor { r ->
            Thread(r, "bootfi-unifiedpush").apply { isDaemon = true }
        }

        private val rng = SecureRandom()

        fun ensureRegistrationToken(context: Context): String {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val existing = prefs.getString(KEY_REG_TOKEN, null)
            if (!existing.isNullOrBlank()) return existing
            val bytes = ByteArray(32)
            rng.nextBytes(bytes)
            val token = bytes.joinToString("") { "%02x".format(it) }
            prefs.edit().putString(KEY_REG_TOKEN, token).apply()
            return token
        }

        internal fun isValidToken(expected: String?, provided: String?): Boolean {
            if (expected.isNullOrBlank() || provided.isNullOrBlank()) return false
            return MessageDigest.isEqual(
                expected.toByteArray(Charsets.UTF_8),
                provided.toByteArray(Charsets.UTF_8),
            )
        }

        internal fun decodeUtf8Strict(bytes: ByteArray): String? = runCatching {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        }.getOrNull()
    }
}
