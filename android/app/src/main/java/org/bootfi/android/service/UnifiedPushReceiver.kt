package org.bootfi.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.SignedBootstrapVerifier

/**
 * Pure FOSS UnifiedPush receiver (`CenPush` pattern — zero Google Play Services).
 *
 * Security invariants:
 * - Strictly gated by user opt-in `allowUnifiedPushBootstrap` stored in app prefs.
 * - Rejects unsigned, oversized (> 64 KiB), or unpinned payloads via Rust `ring` Ed25519 JNI.
 * - Never auto-activates nodes or leaks traffic; only caches verified bootstrap JSON.
 */
class UnifiedPushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_MESSAGE) return
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_ENABLED, false)) return

        val rawBytes = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE)
            ?: intent.getStringExtra(EXTRA_MESSAGE)?.toByteArray(Charsets.UTF_8)
            ?: return
        if (rawBytes.isEmpty() || rawBytes.size > SignedBootstrapVerifier.MAX_BOOTSTRAP_PAYLOAD_BYTES) {
            return
        }
        val pinnedCsv = prefs.getString(KEY_PINNED_PUBKEYS_CSV, "").orEmpty()
        val pinnedKeys = pinnedCsv.split(',').map { it.trim() }.filter { it.length == 64 }
        if (pinnedKeys.isEmpty()) return

        val envelopeText = rawBytes.toString(Charsets.UTF_8)
        val (payload, sigHex) = runCatching {
            val obj = BootfiJson.parseToJsonElement(envelopeText).jsonObject
            val pElem = obj["payload"]?.jsonPrimitive?.takeIf { it.isString } ?: return
            val sElem = obj["signature_hex"]?.jsonPrimitive?.takeIf { it.isString } ?: return
            pElem.content to sElem.content
        }.getOrNull() ?: return

        if (SignedBootstrapVerifier.verify(payload, sigHex, pinnedKeys)) {
            prefs.edit()
                .putString(KEY_LAST_VERIFIED_PAYLOAD, payload)
                .putLong(KEY_LAST_VERIFIED_AT_MS, System.currentTimeMillis())
                .apply()
        }
    }

    companion object {
        const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        const val PREFS_NAME = "bootfi_unifiedpush_bootstrap"
        const val KEY_ENABLED = "enabled"
        const val KEY_PINNED_PUBKEYS_CSV = "pinned_pubkeys_csv"
        const val KEY_LAST_VERIFIED_PAYLOAD = "last_verified_payload"
        const val KEY_LAST_VERIFIED_AT_MS = "last_verified_at_ms"
    }
}
