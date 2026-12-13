package org.bootfi.android.data

import org.bootfi.android.BuildConfig
import org.bootfi.android.model.LocalCompatFormatters
import java.net.HttpURLConnection
import java.net.URL

data class CfProxyRefreshDraft(
    val sourceUrl: String,
    val fetchedAtMs: Long,
    val previousDomains: List<String>,
    val fetchedDomains: List<String>,
    val addedDomains: List<String>,
    val removedDomains: List<String>,
    val baseProfileId: String,
    val baseProfileRevision: Long,
)

/**
 * Clean-room fetcher and decoder for the public Cloudflare Proxy domain pool list
 * (`Flowseal/tg-ws-proxy`), with bounded 16 KiB response reads, strict HTTPS redirect policy,
 * and side-effect-free draft comparison.
 */
object CfProxyDomainUpdater {
    const val UPSTREAM_URL =
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"
    private const val MAX_RESPONSE_BYTES = 16 * 1024
    private const val MAX_DOMAINS = 64
    private const val MAX_REDIRECTS = 3
    private val ALLOWED_UPSTREAM_HOSTS = setOf(
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
    )

    fun isAllowedUpstreamUrl(urlStr: String): Boolean {
        val parsed = runCatching { URL(urlStr) }.getOrNull() ?: return false
        return parsed.protocol.equals("https", ignoreCase = true) &&
            parsed.host.lowercase() in ALLOWED_UPSTREAM_HOSTS
    }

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

    fun buildDraft(
        previousDomains: List<String>,
        fetchedDomains: List<String>,
        sourceUrl: String = UPSTREAM_URL,
        fetchedAtMs: Long = System.currentTimeMillis(),
        baseProfileId: String = "",
        baseProfileRevision: Long = 0L,
    ): CfProxyRefreshDraft {
        val prevNorm = previousDomains.mapNotNull(LocalCompatFormatters::normalizeCfProxyDomain).distinct()
        val nextNorm = fetchedDomains.mapNotNull(LocalCompatFormatters::normalizeCfProxyDomain).distinct()
        val prevSet = prevNorm.toSet()
        val nextSet = nextNorm.toSet()
        return CfProxyRefreshDraft(
            sourceUrl = sourceUrl,
            fetchedAtMs = fetchedAtMs,
            previousDomains = prevNorm,
            fetchedDomains = nextNorm,
            addedDomains = nextNorm.filter { it !in prevSet },
            removedDomains = prevNorm.filter { it !in nextSet },
            baseProfileId = baseProfileId,
            baseProfileRevision = baseProfileRevision,
        )
    }

    fun mergeDomainsForApply(
        existingDomains: List<String>,
        draft: CfProxyRefreshDraft,
        preserveCustomDomains: Boolean,
    ): List<String> {
        val nextSet = draft.fetchedDomains.mapNotNull(LocalCompatFormatters::normalizeCfProxyDomain)
        if (!preserveCustomDomains) {
            return nextSet.distinct().take(MAX_DOMAINS)
        }
        val prevUpstreamSet = draft.previousDomains.toSet()
        val customKept = existingDomains
            .mapNotNull(LocalCompatFormatters::normalizeCfProxyDomain)
            .filter { it !in prevUpstreamSet && it !in nextSet }
        return (customKept + nextSet).distinct().take(MAX_DOMAINS)
    }

    fun fetchUpstreamDomains(
        urlStr: String = UPSTREAM_URL,
        timeoutMs: Int = 5_000,
    ): Result<List<String>> = runCatching {
        var currentUrl = urlStr
        var redirects = 0
        while (true) {
            val parsed = URL(currentUrl)
            require(parsed.protocol.equals("https", ignoreCase = true)) {
                "Upstream CF proxy domain list requires https://"
            }
            require(parsed.host.lowercase() in ALLOWED_UPSTREAM_HOSTS || currentUrl == urlStr) {
                "Disallowed upstream redirect host"
            }
            val conn = (parsed.openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "BootFI/${BuildConfig.VERSION_NAME}")
            }
            try {
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")
                        ?: throw IllegalStateException("HTTP $code redirect missing Location")
                    val resolved = URL(parsed, loc).toString()
                    require(isAllowedUpstreamUrl(resolved)) {
                        "Upstream redirect target is not allowed"
                    }
                    redirects += 1
                    require(redirects <= MAX_REDIRECTS) { "Too many upstream redirects" }
                    currentUrl = resolved
                    continue
                }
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
                return@runCatching domains
            } finally {
                conn.disconnect()
            }
        }
        @Suppress("UNREACHABLE_CODE")
        error("unreachable")
    }
}
