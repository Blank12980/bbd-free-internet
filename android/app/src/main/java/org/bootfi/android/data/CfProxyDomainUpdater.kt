package org.bootfi.android.data

import org.bootfi.android.BuildConfig
import org.bootfi.android.model.LocalCompatFormatters
import java.net.HttpURLConnection
import java.net.URL

/**
 * Clean-room fetcher and decoder for the public Cloudflare Proxy domain pool list
 * (`Flowseal/tg-ws-proxy`), with bounded 16 KiB response reads and strict HTTPS transport.
 */
object CfProxyDomainUpdater {
    const val UPSTREAM_URL =
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"
    private const val MAX_RESPONSE_BYTES = 16 * 1024
    private const val MAX_DOMAINS = 64

    fun decodeShiftedCfDomain(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.length <= 4 || !trimmed.lowercase().endsWith(".com")) {
            return trimmed
        }
        val prefix = trimmed.substring(0, trimmed.length - 4)
        val shift = prefix.count { it in 'a'..'z' || it in 'A'..'Z' }
        val sb = StringBuilder(prefix.length + 6)
        for (ch in prefix) {
            when (ch) {
                in 'a'..'z' -> {
                    val off = ((ch - 'a') + 26 - (shift % 26)) % 26
                    sb.append(('a'.code + off).toChar())
                }
                in 'A'..'Z' -> {
                    val off = ((ch - 'A') + 26 - (shift % 26)) % 26
                    sb.append(('A'.code + off).toChar())
                }
                else -> sb.append(ch)
            }
        }
        sb.append(".co.uk")
        return sb.toString()
    }

    fun parseUpstreamDomainList(body: String): List<String> {
        val out = linkedSetOf<String>()
        for (rawLine in body.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            val candidate = if (line.lowercase().endsWith(".com")) {
                decodeShiftedCfDomain(line)
            } else {
                line
            }
            LocalCompatFormatters.normalizeCfProxyDomain(candidate)?.let { norm ->
                out += norm
                if (out.size >= MAX_DOMAINS) return out.toList()
            }
        }
        return out.toList()
    }

    fun fetchUpstreamDomains(
        urlStr: String = UPSTREAM_URL,
        timeoutMs: Int = 5_000,
    ): Result<List<String>> = runCatching {
        val parsed = URL(urlStr)
        require(parsed.protocol.equals("https", ignoreCase = true)) {
            "Upstream CF proxy domain list requires https://"
        }
        val conn = (parsed.openConnection() as HttpURLConnection).apply {
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "BootFI/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            val buf = ByteArray(MAX_RESPONSE_BYTES + 1)
            val total = conn.inputStream.use { input ->
                var offset = 0
                while (offset < buf.size) {
                    val n = input.read(buf, offset, buf.size - offset)
                    if (n <= 0) break
                    offset += n
                }
                offset
            }
            if (total > MAX_RESPONSE_BYTES) {
                throw IllegalStateException("Response exceeds 16 KiB limit")
            }
            val domains = parseUpstreamDomainList(buf.decodeToString(0, total))
            if (domains.isEmpty()) {
                throw IllegalStateException("Upstream domain list is empty")
            }
            domains
        } finally {
            conn.disconnect()
        }
    }
}
