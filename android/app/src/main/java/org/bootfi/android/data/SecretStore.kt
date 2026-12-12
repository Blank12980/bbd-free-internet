package org.bootfi.android.data

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.bootfi.android.model.SecretBundleDto
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Key-value abstraction for secrets (implemented with Android Keystore AES-GCM in production
 * and in-memory map in JVM unit tests).
 */
interface SecretBackend {
    fun getSecret(ref: String): String?
    fun putSecret(ref: String, value: String)
    fun removeSecret(ref: String)
    fun listRefs(): Set<String>
}

/**
 * Direct Android Keystore AES-256-GCM secret storage backed by SharedPreferences.
 * Avoids deprecated `EncryptedSharedPreferences` and recovers cleanly if Keystore state resets.
 */
class EncryptedSecretBackend(context: Context) : SecretBackend {
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = runCatching { ks.getKey(KEY_ALIAS, null) as? SecretKey }.getOrNull()
        if (existing != null) return existing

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
        return keyGen.generateKey()
    }

    override fun getSecret(ref: String): String? {
        val encoded = prefs.getString(ref, null) ?: return null
        return runCatching {
            val raw = Base64.decode(encoded, Base64.NO_WRAP)
            if (raw.size <= IV_SIZE_BYTES) return null
            val iv = raw.copyOfRange(0, IV_SIZE_BYTES)
            val cipherText = raw.copyOfRange(IV_SIZE_BYTES, raw.size)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(cipherText), Charsets.UTF_8)
        }.getOrElse {
            // Corrupted ciphertext or invalidated Keystore key: remove unreadable entry cleanly.
            prefs.edit().remove(ref).apply()
            null
        }
    }

    override fun putSecret(ref: String, value: String) {
        runCatching {
            val iv = ByteArray(IV_SIZE_BYTES)
            SecureRandom().nextBytes(iv)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + encrypted.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(encrypted, 0, combined, iv.size, encrypted.size)
            prefs.edit().putString(ref, Base64.encodeToString(combined, Base64.NO_WRAP)).apply()
        }
    }

    override fun removeSecret(ref: String) {
        prefs.edit().remove(ref).apply()
    }

    override fun listRefs(): Set<String> = prefs.all.keys.toSet()

    private companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS = "bootfi_secrets_aes256_v1"
        const val PREFS_NAME = "bootfi_keystore_secrets_v2"
        const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_SIZE_BYTES = 12
        const val TAG_BITS = 128
    }
}

class InMemorySecretBackend : SecretBackend {
    private val map = linkedMapOf<String, String>()

    override fun getSecret(ref: String): String? = map[ref]

    override fun putSecret(ref: String, value: String) {
        map[ref] = value
    }

    override fun removeSecret(ref: String) {
        map.remove(ref)
    }

    override fun listRefs(): Set<String> = map.keys.toSet()
}

/**
 * Isolates node private keys and proxy passwords from exported JSON profiles and diagnostics.
 */
class SecretStore(private val backend: SecretBackend) {
    fun saveSecret(ref: String, value: String) {
        if (ref.isNotBlank() && value.isNotEmpty()) {
            backend.putSecret(ref, value)
        }
    }

    fun getSecret(ref: String): String? = backend.getSecret(ref)

    fun deleteSecret(ref: String) {
        backend.removeSecret(ref)
    }

    fun exportForNative(referencedKeys: Set<String>): SecretBundleDto {
        val out = linkedMapOf<String, String>()
        for (k in referencedKeys) {
            backend.getSecret(k)?.let { v -> out[k] = v }
        }
        return SecretBundleDto(secrets = out)
    }

    fun pruneUnreferenced(activeRefs: Set<String>) {
        for (existing in backend.listRefs()) {
            if (existing !in activeRefs) {
                backend.removeSecret(existing)
            }
        }
    }
}
