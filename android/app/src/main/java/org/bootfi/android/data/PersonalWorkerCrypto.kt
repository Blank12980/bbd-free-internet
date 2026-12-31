package org.bootfi.android.data

import org.bootfi.android.model.EncryptedProfileEnvelopeDto
import java.net.Inet4Address
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

object PersonalWorkerUrlValidator {
    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val hostRegex = Regex("""^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$""")

    /**
     * Normalizes a personal Cloudflare Worker base URL to `https://host[:port]` with no trailing slash.
     * Rejects non-HTTPS schemes, userinfo, IP literals, localhost/local/internal domains, and queries/fragments.
     */
    fun normalizeBaseUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 }) return null
        val withScheme = if ("://" !in trimmed) "https://$trimmed" else trimmed
        val uri = runCatching { URI(withScheme) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true) && !uri.scheme.equals("wss", ignoreCase = true)) {
            return null
        }
        if (uri.userInfo != null) return null
        if (uri.port == 0 || uri.port < -1 || uri.port > 65535) return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        if (!isAllowedPublicHostname(host)) return null
        val portPart = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
        return "https://$host$portPart"
    }

    fun isAllowedPublicHostname(rawHost: String): Boolean {
        val host = rawHost.trim().lowercase().trimEnd('.')
        if (host.isEmpty() || ':' in host || '.' !in host) return false
        if (host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            host.endsWith(".home.arpa")
        ) {
            return false
        }
        if (ipv4Regex.matches(host)) return false
        if (host.split('.').all { lbl -> lbl.startsWith("0x") || lbl.all(Char::isDigit) }) return false
        return hostRegex.matches(host)
    }

    fun extractHost(baseUrl: String): String? =
        normalizeBaseUrl(baseUrl)?.let { runCatching { URI(it).host?.lowercase() }.getOrNull() }

    /**
     * Validates an optional `?proxyip=HOST[:PORT]` fallback value.
     * Accepts public hostnames or public IPv4 literals; rejects private/loopback/link-local ranges and port 25.
     */
    fun validateProxyIpFallback(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        if (trimmed.any { it.isWhitespace() || it.code < 0x20 || it == '/' || it == '?' || it == '#' }) {
            return null
        }
        val colonIdx = trimmed.lastIndexOf(':')
        val (host, port) = if (colonIdx > 0) {
            val portStr = trimmed.substring(colonIdx + 1)
            val parsedPort = portStr.toIntOrNull() ?: return null
            if (parsedPort !in 1..65535 || parsedPort == 25) return null
            trimmed.substring(0, colonIdx) to parsedPort
        } else {
            trimmed to 443
        }
        val cleanHost = host.lowercase().trimEnd('.')
        val valid = if (ipv4Regex.matches(cleanHost)) {
            isPublicIpv4(cleanHost)
        } else {
            isAllowedPublicHostname(cleanHost)
        }
        if (!valid) return null
        return if (port == 443) cleanHost else "$cleanHost:$port"
    }

    private fun isPublicIpv4(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { p ->
            val v = p.toIntOrNull() ?: return false
            if (v !in 0..255) return false
            if (p.length > 1 && p.startsWith('0')) return false
            v
        }
        val (a, b) = octets[0] to octets[1]
        if (a == 0 || a == 10 || a == 127) return false
        if (a == 100 && b in 64..127) return false
        if (a == 169 && b == 254) return false
        if (a == 172 && b in 16..31) return false
        if (a == 192 && b == 168) return false
        if (a == 192 && b == 0) return false
        if (a == 198 && (b == 18 || b == 19)) return false
        if (a >= 224) return false
        return runCatching { Inet4Address.getByName(ip) }.isSuccess
    }
}

/**
 * Cross-platform sub-token derivation matching `workers/personal-gateway/src/auth.js`:
 * - `deriveSubToken(token, domain, length)` -> lowercase hex prefix of `SHA-256("${domain}:${token}")`
 * - `deriveVlessUuid(token)` -> UUID v4-formatted lowercase hex of `SHA-256("bootfi-vless-uuid-v1:${token}")[0..15]`
 */
object PersonalWorkerTokenDerivation {
    const val DOMAIN_DOH = "bootfi-doh-v1"
    const val DOMAIN_TELEGRAM = "bootfi-tg-v1"
    const val DOMAIN_VLESS_UUID = "bootfi-vless-uuid-v1"

    fun sha256Bytes(input: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))

    fun deriveSubToken(masterToken: String, domain: String, hexLength: Int = 24): String {
        require(masterToken.isNotBlank()) { "masterToken must not be blank" }
        val digest = sha256Bytes("$domain:$masterToken")
        val hex = digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return hex.take(hexLength.coerceIn(8, 64))
    }

    fun deriveDohSubToken(masterToken: String): String =
        deriveSubToken(masterToken, DOMAIN_DOH, 24)

    fun deriveTelegramSubToken(masterToken: String): String =
        deriveSubToken(masterToken, DOMAIN_TELEGRAM, 24)

    fun deriveVlessUuid(masterToken: String): String {
        require(masterToken.isNotBlank()) { "masterToken must not be blank" }
        val bytes = sha256Bytes("$DOMAIN_VLESS_UUID:$masterToken").copyOf(16)
        bytes[6] = ((bytes[6].toInt() and 0x0f) or 0x40).toByte()
        bytes[8] = ((bytes[8].toInt() and 0x3f) or 0x80).toByte()
        val hex = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20, 32)}"
    }
}

/**
 * Zero-knowledge E2EE profile sync envelope using PBKDF2-HMAC-SHA256 (120,000 iterations)
 * + AES-256-GCM (12-byte IV, 128-bit auth tag, AAD = `"bootfi-profile-sync-v1"`).
 */
object PersonalWorkerSyncCrypto {
    private const val ITERATIONS = 120_000
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val KEY_BITS = 256
    private const val TAG_BITS = 128
    private val AAD = "bootfi-profile-sync-v1".toByteArray(Charsets.UTF_8)
    private val rng = SecureRandom()

    fun encrypt(
        plaintext: String,
        passphrase: String,
        nowMs: Long = System.currentTimeMillis(),
    ): EncryptedProfileEnvelopeDto {
        require(passphrase.length >= 6) { "Passphrase must be at least 6 characters" }
        val salt = ByteArray(SALT_BYTES).also { rng.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { rng.nextBytes(it) }
        val key = deriveKey(passphrase, salt, ITERATIONS)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(AAD)
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val enc = Base64.getEncoder()
        return EncryptedProfileEnvelopeDto(
            version = 1,
            kdf = "pbkdf2-sha256",
            iterations = ITERATIONS,
            saltB64 = enc.encodeToString(salt),
            ivB64 = enc.encodeToString(iv),
            ciphertextB64 = enc.encodeToString(ct),
            updatedAtMs = nowMs,
        )
    }

    fun decrypt(
        envelope: EncryptedProfileEnvelopeDto,
        passphrase: String,
    ): Result<String> = runCatching {
        require(envelope.version == 1) { "Unsupported envelope version ${envelope.version}" }
        require(envelope.kdf == "pbkdf2-sha256") { "Unsupported KDF ${envelope.kdf}" }
        require(envelope.iterations in 10_000..1_000_000) { "Invalid PBKDF2 iteration count" }
        val dec = Base64.getDecoder()
        val salt = dec.decode(envelope.saltB64)
        val iv = dec.decode(envelope.ivB64)
        val ct = dec.decode(envelope.ciphertextB64)
        require(salt.size == SALT_BYTES) { "Invalid salt length" }
        require(iv.size == IV_BYTES) { "Invalid IV length" }
        val key = deriveKey(passphrase, salt, envelope.iterations)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(AAD)
        val plain = cipher.doFinal(ct)
        String(plain, Charsets.UTF_8)
    }

    private fun deriveKey(passphrase: String, salt: ByteArray, iterations: Int): SecretKeySpec {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, KEY_BITS)
        return try {
            val encoded = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            SecretKeySpec(encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }
}
