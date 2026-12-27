package org.bootfi.android.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.PrivacyConsentState
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPOutputStream

internal fun quantizeTsBucketSImpl(nowMs: Long): Long =
    Math.floorDiv(Math.floorDiv(nowMs, 1000L), TelemetryCollector.TS_BUCKET_SECONDS) * TelemetryCollector.TS_BUCKET_SECONDS

internal fun extractEventsImpl(
    report: AvailabilityDiagReportDto,
    networkType: String,
    metered: Boolean,
    nowMs: Long,
    episodeId: String = "",
): List<TelemetryEventDto> {
    val modeName = report.mode.name.lowercase()
    val netType = normalizeNetworkType(networkType)
    val bucketS = quantizeTsBucketSImpl(nowMs)
    val quantizedMs = bucketS * 1000L
    val epId = episodeId.ifEmpty { "ep_${bucketS}" }
    val out = mutableListOf<TelemetryEventDto>()
    var seq = 0

    for (t in report.targets) {
        val serviceClass = normalizeServiceClass(t.category)
        val ipFamily = t.resolvedIp?.let { ip -> if (':' in ip) "v6" else "v4" }
        val statusStr = t.status.name.lowercase()
        val rawRootCause = t.rootCause.name.lowercase()
        val winningMethodStr = t.winningMethod?.name?.lowercase()
        val portClass = classifyPort(t.port)
        val protocol = classifyProtocol(t.port)
        val httpStatusClass = t.httpStatus?.let { "${it / 100}xx" }

        val directProbe = t.strategies.firstOrNull {
            val low = it.strategy.lowercase()
            low == "plain" || low == "direct" || low == "direct_noop"
        }
        val desyncSucceeded = t.strategies.any {
            val low = it.strategy.lowercase()
            it.ok && low != "plain" && low != "direct" && low != "direct_noop"
        }
        val directFailed = if (directProbe != null) {
            !directProbe.ok
        } else {
            t.status != org.bootfi.android.model.ServiceCheckStatus.OK_DIRECT
        }
        val directFailKind = if (directFailed) {
            sanitizeErrorCodeImpl(directProbe?.error ?: t.detail)
        } else {
            sanitizeErrorCodeImpl(directProbe?.error)
        }
        val counterfactualTspu = directFailed && desyncSucceeded

        val netCtx = TelemetryNetContextDto(
            transport = netType,
            ipFamily = ipFamily,
            metered = metered,
        )
        val targetCtx = TelemetryTargetContextDto(
            serviceClass = serviceClass,
            protocol = protocol,
            portClass = portClass,
            port = t.port,
        )

        if (t.strategies.isEmpty()) {
            val directOk = t.tcpOk && (t.tlsOk != false)
            val errCode = if (!directOk) sanitizeErrorCodeImpl(t.detail) else null
            val ratio = if (!t.tcpOk || t.tlsOk == false) {
                if (errCode == "conn_reset") computeRstRatio(t.tcpRttMs, t.tlsRttMs) else null
            } else {
                null
            }
            val (resolvedRc, labelSrc, conf) = resolveRootCauseV2(
                rawRootCause = rawRootCause,
                dnsHijacked = t.dnsHijacked,
                counterfactualTspu = false,
                failKind = errCode,
                rstLatencyRatio = ratio,
            )
            out += TelemetryEventDto(
                tsMs = quantizedMs,
                tsBucketS = bucketS,
                probeSeq = seq++,
                episodeId = epId,
                runMode = modeName,
                diagMode = modeName,
                serviceClass = serviceClass,
                port = t.port,
                networkType = netType,
                ipFamily = ipFamily,
                metered = metered,
                strategy = null,
                bestDesync = t.bestDesync,
                winningMethod = winningMethodStr,
                status = statusStr,
                rootCause = rawRootCause,
                dnsMs = t.dnsMs,
                dnsHijacked = t.dnsHijacked,
                tcpOk = t.tcpOk,
                tcpRttMs = t.tcpRttMs,
                tlsOk = t.tlsOk,
                tlsRttMs = t.tlsRttMs,
                httpStatus = t.httpStatus,
                httpDpiRedirect = t.httpDpiRedirect,
                bodyProbeKb = t.bodyProbeKb,
                bodyOk = null,
                quicOk = t.quicOk,
                quicRttMs = t.quicRttMs,
                ok = t.tcpOk && (t.tlsOk != false),
                errorCode = errCode,
                net = netCtx,
                target = targetCtx,
                action = TelemetryActionContextDto(
                    method = "direct",
                    strategyIr = "v1:1000",
                    legacyName = "direct",
                    attemptIdx = 0,
                    isDirectBaseline = true,
                ),
                outcome = TelemetryOutcomeDto(
                    ok = t.tcpOk && (t.tlsOk != false),
                    status = statusStr,
                    failKind = errCode,
                    httpStatusClass = httpStatusClass,
                    dnsHijacked = t.dnsHijacked,
                ),
                metrics = TelemetryMetricsDto(
                    dnsMs = t.dnsMs,
                    synRttMs = t.tcpRttMs,
                    failOrTtfbMs = t.tlsRttMs,
                    rstLatencyRatio = ratio,
                ),
                diag = TelemetryDiagDto(
                    rootCause = resolvedRc,
                    labelSource = labelSrc,
                    labelConfidence = conf,
                ),
            )
        } else {
            for ((idx, s) in t.strategies.withIndex()) {
                val safeStrat = s.strategy.take(48)
                val isDirect = safeStrat.equals("plain", ignoreCase = true) ||
                    safeStrat.equals("direct", ignoreCase = true) ||
                    safeStrat.equals("direct_noop", ignoreCase = true)
                val errCode = sanitizeErrorCodeImpl(s.error)
                val failOrTtfb = s.tlsRttMs
                val ratio = if (!s.ok && errCode == "conn_reset") {
                    computeRstRatio(t.tcpRttMs, s.tlsRttMs)
                } else {
                    null
                }
                val (resolvedRc, labelSrc, conf) = resolveRootCauseV2(
                    rawRootCause = rawRootCause,
                    dnsHijacked = t.dnsHijacked,
                    counterfactualTspu = counterfactualTspu,
                    failKind = directFailKind ?: errCode,
                    rstLatencyRatio = ratio,
                )
                out += TelemetryEventDto(
                    tsMs = quantizedMs,
                    tsBucketS = bucketS,
                    probeSeq = seq++,
                    episodeId = epId,
                    runMode = modeName,
                    diagMode = modeName,
                    serviceClass = serviceClass,
                    port = t.port,
                    networkType = netType,
                    ipFamily = ipFamily,
                    metered = metered,
                    strategy = safeStrat,
                    bestDesync = t.bestDesync,
                    winningMethod = winningMethodStr,
                    status = statusStr,
                    rootCause = rawRootCause,
                    dnsMs = t.dnsMs,
                    dnsHijacked = t.dnsHijacked,
                    tcpOk = t.tcpOk,
                    tcpRttMs = t.tcpRttMs,
                    tlsOk = s.ok,
                    tlsRttMs = failOrTtfb,
                    httpStatus = t.httpStatus,
                    httpDpiRedirect = t.httpDpiRedirect,
                    bodyProbeKb = t.bodyProbeKb,
                    bodyOk = s.bodyOk,
                    quicOk = t.quicOk,
                    quicRttMs = t.quicRttMs,
                    ok = s.ok,
                    errorCode = errCode,
                    net = netCtx,
                    target = targetCtx,
                    action = TelemetryActionContextDto(
                        method = if (isDirect) "direct" else "local_ir",
                        strategyIr = StrategyIrMapper.toCanonicalIr(safeStrat),
                        legacyName = safeStrat,
                        attemptIdx = idx,
                        isDirectBaseline = isDirect,
                    ),
                    outcome = TelemetryOutcomeDto(
                        ok = s.ok,
                        status = statusStr,
                        failKind = errCode,
                        httpStatusClass = httpStatusClass,
                        dnsHijacked = t.dnsHijacked,
                    ),
                    metrics = TelemetryMetricsDto(
                        dnsMs = t.dnsMs,
                        synRttMs = t.tcpRttMs,
                        failOrTtfbMs = failOrTtfb,
                        rstLatencyRatio = ratio,
                    ),
                    diag = TelemetryDiagDto(
                        rootCause = resolvedRc,
                        labelSource = labelSrc,
                        labelConfidence = conf,
                    ),
                )
            }
        }
    }
    return out
}

internal fun computeRstRatio(synRttMs: Int?, failMs: Int?): Double? {
    if (synRttMs == null || synRttMs <= 0 || failMs == null || failMs < 0) return null
    val raw = failMs.toDouble() / synRttMs.toDouble()
    return kotlin.math.round(raw * 1000.0) / 1000.0
}

internal fun resolveRootCauseV2(
    rawRootCause: String,
    dnsHijacked: Boolean,
    counterfactualTspu: Boolean,
    failKind: String?,
    rstLatencyRatio: Double?,
): Triple<String, String, Double> {
    if (dnsHijacked) {
        return Triple("dns_poisoned", "heuristic", 0.95)
    }
    if (counterfactualTspu) {
        val rc = if (failKind == "conn_reset") "tspu_sni_rst" else "tspu_sni_drop"
        return Triple(rc, "desync_counterfactual", 0.96)
    }
    if (failKind == "conn_reset" && rstLatencyRatio != null && rstLatencyRatio < 0.65) {
        return Triple("tspu_sni_rst", "signature_rst_ratio", 0.84)
    }
    val mapped = when (rawRootCause) {
        "none" -> "none"
        "path_dpi_tls" -> "tspu_sni_drop"
        "path_dpi_16k_throttle" -> "tspu_midstream_16k"
        "path_ip_blocked" -> "ip_blackhole"
        "service_geo_blocked" -> "origin_geo_block"
        "service_rate_limited" -> "origin_rate_limit"
        "network_offline" -> "local_offline"
        "dns_hijacked" -> "dns_poisoned"
        "tspu_sni_rst", "tspu_sni_drop", "tspu_midstream_16k", "tspu_quic_drop",
        "tspu_http_block", "ip_blackhole", "whitelist_foreign_drop", "dns_poisoned",
        "origin_geo_block", "origin_rate_limit", "local_offline", "inconclusive",
        -> rawRootCause
        else -> "inconclusive"
    }
    return Triple(mapped, "heuristic", 0.60)
}

internal fun classifyProtocol(port: Int): String = when (port) {
    80 -> "http11"
    5222 -> "wa_noise"
    53, 853 -> "dns"
    else -> "tls13"
}

internal fun classifyPort(port: Int): String = when (port) {
    443 -> "https_443"
    80 -> "http_80"
    5222 -> "noise_5222"
    53, 853 -> "dns"
    else -> "other"
}

internal fun normalizeNetworkType(raw: String): String {
    val l = raw.trim().lowercase()
    return when {
        "wifi" in l -> "wifi"
        "cell" in l || "mobile" in l || "lte" in l || "5g" in l -> "cellular"
        "eth" in l -> "ethernet"
        else -> "other"
    }
}

internal fun normalizeServiceClass(category: String): String {
    val l = category.trim().lowercase()
    return when {
        l.isEmpty() -> "other"
        l in setOf("youtube", "video", "media") -> "media"
        l in setOf("telegram", "whatsapp", "discord", "messenger", "chat", "messaging") -> "messaging"
        l in setOf("web", "https", "api", "cdn", "ws", "quic", "dns", "connectivity", "base") -> l
        else -> l.filter { it in 'a'..'z' || it in '0'..'9' || it == '_' }.take(24).ifEmpty { "other" }
    }
}

internal val HTTP_429_REGEX = Regex("""\b429\b""")
internal val HTTP_403_REGEX = Regex("""\b403\b""")
internal val HTTP_5XX_REGEX = Regex("""\b50[0234]\b""")

/** Maps free-text error strings to coarse non-PII codes (never leaks hostnames or IPs). */
internal fun sanitizeErrorCodeImpl(raw: String?): String? {
    if (raw.isNullOrBlank()) return null
    val l = raw.lowercase()
    return when {
        "reset" in l || "rst" in l -> "conn_reset"
        "timeout" in l || "timed out" in l -> "timeout"
        "refused" in l -> "conn_refused"
        "eof" in l || "unexpected eof" in l -> "unexpected_eof"
        "broken pipe" in l -> "broken_pipe"
        "alert" in l || "handshake" in l || "tls" in l -> "tls_error"
        "cert" in l || "mitm" in l -> "cert_error"
        "dns" in l || "nxdomain" in l -> "dns_error"
        HTTP_429_REGEX.containsMatchIn(l) || "rate" in l -> "rate_limited"
        HTTP_403_REGEX.containsMatchIn(l) || "waf" in l -> "http_403"
        HTTP_5XX_REGEX.containsMatchIn(l) -> "http_5xx"
        else -> "other_error"
    }
}

/** Builds a representative zero-PII Telemetry v2 batch sample for the Onboarding raw JSON inspector. */
internal fun samplePreviewJsonImpl(
    appVersion: String,
    buildChannel: String = "release",
): String {
    val bucket = 1_766_400_300L
    val sampleEvent = TelemetryEventDto(
        tsMs = bucket * 1000L,
        tsBucketS = bucket,
        probeSeq = 1,
        episodeId = "ep_sample_01",
        runMode = "quick",
        isExploration = false,
        diagMode = "quick",
        serviceClass = "media",
        port = 443,
        networkType = "cellular",
        ipFamily = "v4",
        metered = true,
        strategy = "disorder1_tlsrec_sni",
        bestDesync = "disorder1_tlsrec_sni",
        winningMethod = "local_ir",
        status = "ok_with_desync",
        rootCause = "tspu_sni_rst",
        dnsMs = 14,
        dnsHijacked = false,
        tcpOk = true,
        tcpRttMs = 46,
        tlsOk = true,
        tlsRttMs = 112,
        ok = true,
        net = TelemetryNetContextDto(
            transport = "cellular",
            ipFamily = "v4",
            metered = true,
        ),
        target = TelemetryTargetContextDto(
            serviceClass = "media",
            protocol = "tls13",
            portClass = "https_443",
            port = 443,
        ),
        action = TelemetryActionContextDto(
            method = "local_ir",
            strategyIr = StrategyIrMapper.toCanonicalIr("disorder1_tlsrec_sni"),
            legacyName = "disorder1_tlsrec_sni",
            attemptIdx = 1,
            isDirectBaseline = false,
        ),
        outcome = TelemetryOutcomeDto(
            ok = true,
            status = "ok_with_desync",
            dnsHijacked = false,
        ),
        metrics = TelemetryMetricsDto(
            dnsMs = 14,
            synRttMs = 46,
            failOrTtfbMs = 112,
            rstLatencyRatio = 0.217,
        ),
        diag = TelemetryDiagDto(
            rootCause = "tspu_sni_rst",
            labelSource = "desync_counterfactual",
            labelConfidence = 0.96,
        ),
    )
    val payload = TelemetryBatchPayloadDto(
        schemaVersion = 2,
        irVersion = 1,
        buildChannel = buildChannel,
        appVersion = appVersion,
        sessionSalt = "e3b0c44298fc1c14",
        events = listOf(sampleEvent),
    )
    return BootfiPrettyJson.encodeToString(payload)
}

internal fun gzipImpl(bytes: ByteArray): ByteArray {
    val bos = ByteArrayOutputStream()
    GZIPOutputStream(bos).use { it.write(bytes) }
    return bos.toByteArray()
}
