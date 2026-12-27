package org.bootfi.android.data

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import org.bootfi.android.model.SecretBundleDto
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

sealed class SecretReadResult {
    data class Present(val value: String) : SecretReadResult()
    data object Missing : SecretReadResult()
    data class TemporarilyUnavailable(val reasonCode: String) : SecretReadResult()
    data class Corrupted(val reasonCode: String) : SecretReadResult()
}

sealed class SecretExportResult {
    data class Ok(val bundle: SecretBundleDto) : SecretExportResult()
    data class Incomplete(
        val partialBundle: SecretBundleDto,
        val missingRefs: Set<String>,
        val temporarilyUnavailableRefs: Set<String>,
        val corruptedRefs: Set<String>,
    ) : SecretExportResult()
}

/**
 * Key-value abstraction for secrets (implemented with Android Keystore AES-GCM in production
 * and in-memory map in JVM unit tests).
 */
interface SecretBackend {
    fun getSecret(ref: String): String? = (readSecret(ref) as? SecretReadResult.Present)?.value
    fun readSecret(ref: String): SecretReadResult
    fun putSecret(ref: String, value: String) {
        putSecretChecked(ref, value)
    }
    fun putSecretChecked(ref: String, value: String): Boolean
    fun removeSecret(ref: String)
    fun listRefs(): Set<String>
    fun listRefsChecked(): Result<Set<String>> = runCatching { listRefs() }
}

/**
 * Direct Android Keystore AES-256-GCM secret storage backed by SharedPreferences.
 * Preserves corrupted or temporarily locked entries so Keystore lock/auth glitches
 * never silently erase keys belonging to any profile.
 */
class EncryptedSecretBackend internal constructor(
    private val prefs: SharedPreferences,
    private val keyProvider: () -> SecretKey,
) : SecretBackend {
    constructor(context: Context) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        keyProvider = { getOrCreateKey() },
    )

    private fun aadBytes(ref: String): ByteArray =
        "$PREFS_NAME:$ref".toByteArray(Charsets.UTF_8)

    override fun readSecret(ref: String): SecretReadResult {
        val encoded = try {
            prefs.getString(ref, null)
        } catch (_: Throwable) {
            return SecretReadResult.TemporarilyUnavailable("prefs_read_failed")
        } ?: return SecretReadResult.Missing

        return try {
            val isV2Aad = encoded.startsWith(PREFIX_V2_AAD)
            val b64 = if (isV2Aad) encoded.removePrefix(PREFIX_V2_AAD) else encoded
            val raw = Base64.decode(b64, Base64.NO_WRAP)
            if (raw.size <= IV_SIZE_BYTES) {
                return SecretReadResult.Corrupted("ciphertext_truncated")
            }
            val iv = raw.copyOfRange(0, IV_SIZE_BYTES)
            val cipherText = raw.copyOfRange(IV_SIZE_BYTES, raw.size)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keyProvider(), GCMParameterSpec(TAG_BITS, iv))
            if (isV2Aad) {
                cipher.updateAAD(aadBytes(ref))
            }
            SecretReadResult.Present(String(cipher.doFinal(cipherText), Charsets.UTF_8))
        } catch (_: AEADBadTagException) {
            SecretReadResult.Corrupted("aead_bad_tag")
        } catch (_: KeyPermanentlyInvalidatedException) {
            SecretReadResult.Corrupted("key_permanently_invalidated")
        } catch (_: IllegalArgumentException) {
            SecretReadResult.Corrupted("invalid_ciphertext_encoding")
        } catch (_: UserNotAuthenticatedException) {
            SecretReadResult.TemporarilyUnavailable("keystore_locked")
        } catch (_: UnrecoverableKeyException) {
            SecretReadResult.TemporarilyUnavailable("keystore_key_unavailable")
        } catch (_: KeyStoreException) {
            SecretReadResult.TemporarilyUnavailable("keystore_unavailable")
        } catch (_: ProviderException) {
            SecretReadResult.TemporarilyUnavailable("keystore_provider_error")
        } catch (_: Throwable) {
            SecretReadResult.TemporarilyUnavailable("decrypt_unavailable")
        }
    }

    override fun putSecretChecked(ref: String, value: String): Boolean {
        return try {
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            // Let AndroidKeyStore generate the randomized 12-byte GCM IV (caller-provided IV is rejected on device).
            cipher.init(Cipher.ENCRYPT_MODE, keyProvider())
            cipher.updateAAD(aadBytes(ref))
            val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            val iv = cipher.iv
            if (iv == null || iv.size != IV_SIZE_BYTES) {
                return false
            }
            val combined = ByteArray(iv.size + encrypted.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(encrypted, 0, combined, iv.size, encrypted.size)
            val encoded = PREFIX_V2_AAD + Base64.encodeToString(combined, Base64.NO_WRAP)
            if (!prefs.edit().putString(ref, encoded).commit()) {
                return false
            }
            val verified = readSecret(ref)
            verified is SecretReadResult.Present && verified.value == value
        } catch (_: Throwable) {
            false
        }
    }

    override fun removeSecret(ref: String) {
        prefs.edit().remove(ref).commit()
    }

    override fun listRefs(): Set<String> = prefs.all.keys.toSet()

    override fun listRefsChecked(): Result<Set<String>> = runCatching { prefs.all.keys.toSet() }

    private companion object {
        val keyLock = Any()
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS = "bootfi_secrets_aes256_v1"
        const val PREFS_NAME = "bootfi_keystore_secrets_v2"
        const val PREFIX_V2_AAD = "v2:"
        const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_SIZE_BYTES = 12
        const val TAG_BITS = 128

        fun getOrCreateKey(): SecretKey = synchronized(keyLock) {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return@synchronized existing

            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            keyGen.init(spec)
            keyGen.generateKey()
        }
    }
}

class InMemorySecretBackend : SecretBackend {
    private val map = linkedMapOf<String, String>()
    var failWrites: Boolean = false
    var failListRefs: Boolean = false
    val temporarilyUnavailableRefs = mutableSetOf<String>()
    val corruptedRefs = mutableSetOf<String>()

    override fun readSecret(ref: String): SecretReadResult = when {
        ref in temporarilyUnavailableRefs -> SecretReadResult.TemporarilyUnavailable("keystore_locked")
        ref in corruptedRefs -> SecretReadResult.Corrupted("aead_bad_tag")
        ref in map -> SecretReadResult.Present(map.getValue(ref))
        else -> SecretReadResult.Missing
    }

    override fun putSecretChecked(ref: String, value: String): Boolean {
        if (failWrites) return false
        map[ref] = value
        corruptedRefs.remove(ref)
        temporarilyUnavailableRefs.remove(ref)
        return true
    }

    override fun removeSecret(ref: String) {
        map.remove(ref)
        corruptedRefs.remove(ref)
        temporarilyUnavailableRefs.remove(ref)
    }

    override fun listRefs(): Set<String> = map.keys.toSet()

    override fun listRefsChecked(): Result<Set<String>> =
        if (failListRefs) {
            Result.failure(IllegalStateException("secret_list_unavailable"))
        } else {
            Result.success((map.keys + temporarilyUnavailableRefs + corruptedRefs).toSet())
        }
}

/**
 * Isolates node private keys and proxy passwords from exported JSON profiles and diagnostics.
 */
class SecretStore(private val backend: SecretBackend) {
    fun generateOpaqueRef(prefix: String = "sec"): String {
        val tok = UUID.randomUUID().toString().replace("-", "").take(16)
        return "${prefix}_$tok"
    }

    fun saveSecret(ref: String, value: String) {
        if (ref.isNotBlank() && value.isNotEmpty()) {
            backend.putSecret(ref, value)
        }
    }

    fun saveSecretChecked(ref: String, value: String): Boolean {
        if (ref.isBlank() || value.isEmpty()) return false
        return backend.putSecretChecked(ref, value)
    }

    fun readSecret(ref: String): SecretReadResult {
        if (ref.isBlank()) return SecretReadResult.Missing
        return backend.readSecret(ref)
    }

    fun getSecret(ref: String): String? =
        (readSecret(ref) as? SecretReadResult.Present)?.value

    fun deleteSecret(ref: String) {
        backend.removeSecret(ref)
    }

    fun exportForNativeChecked(referencedKeys: Set<String>): SecretExportResult {
        val out = linkedMapOf<String, String>()
        val missing = linkedSetOf<String>()
        val tempUnavailable = linkedSetOf<String>()
        val corrupted = linkedSetOf<String>()
        for (k in referencedKeys) {
            when (val res = readSecret(k)) {
                is SecretReadResult.Present -> out[k] = res.value
                SecretReadResult.Missing -> missing += k
                is SecretReadResult.TemporarilyUnavailable -> tempUnavailable += k
                is SecretReadResult.Corrupted -> corrupted += k
            }
        }
        val bundle = SecretBundleDto(secrets = out)
        return if (missing.isEmpty() && tempUnavailable.isEmpty() && corrupted.isEmpty()) {
            SecretExportResult.Ok(bundle)
        } else {
            SecretExportResult.Incomplete(
                partialBundle = bundle,
                missingRefs = missing,
                temporarilyUnavailableRefs = tempUnavailable,
                corruptedRefs = corrupted,
            )
        }
    }

    fun exportForNative(referencedKeys: Set<String>): SecretBundleDto {
        val out = linkedMapOf<String, String>()
        for (k in referencedKeys) {
            getSecret(k)?.let { v -> out[k] = v }
        }
        return SecretBundleDto(secrets = out)
    }

    fun pruneUnreferenced(activeRefs: Set<String>, storageComplete: Boolean = true) {
        if (!storageComplete) return
        val existing = backend.listRefsChecked().getOrNull() ?: return
        for (ref in existing) {
            if (ref !in activeRefs) {
                backend.removeSecret(ref)
            }
        }
    }
}
