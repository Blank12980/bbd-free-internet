package org.bootfi.android.service

import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import kotlin.random.Random

/** A finite runtime role or a configured endpoint. No URLs from user traffic. */
data class ProbeScope(
    val profile: String,
    val service: String,
    val role: String = service,
    val host: String? = null,
) {
    fun matches(target: ServiceTargetReportDto): Boolean =
        (target.profileId == null || profile == target.profileId) &&
            service == (target.serviceId ?: target.category) &&
            (host == null || target.host.equals(host, ignoreCase = true))

    fun selects(profileId: String, rule: DomainServiceRule) =
        profile == profileId && service == rule.id && rule.enabled && rule.action !is DomainRouteAction.Block

    companion object {
        fun forRole(profile: ProfileConfig, role: String, pack: String? = null): ProbeScope? {
            val service = role.substringBefore('.')
            val matches = DomainProfileDefaults.enforceExternalNodeGate(profile).domainProfiles
                .filter { it.enabled && (pack == null || it.id == pack) }
                .flatMap { dp ->
                    dp.rules.filter { it.enabled && it.id == service && it.action !is DomainRouteAction.Block }
                        .map { dp.id to it }
                }
            // The engine cannot disambiguate identical rule IDs in different packs.
            val (id, rule) = matches.singleOrNull() ?: return null
            if (pack == null && rule.action !is DomainRouteAction.Auto) return null
            val host = rule.probes.firstOrNull { probe ->
                role != service && roleFor(service, probe.host) == role
            }?.host ?: if (service == "telegram" && role.startsWith("telegram.dc")) {
                if (role.startsWith("telegram.dc4")) "kws4.web.telegram.org" else "kws2.web.telegram.org"
            } else {
                null
            }
            return ProbeScope(id, service, role, host?.trim()?.trimEnd('.')?.lowercase())
        }

        fun from(target: ServiceTargetReportDto): ProbeScope? {
            val service = target.serviceId ?: target.category
            val id = target.profileId ?: return null
            return ProbeScope(id, service, roleFor(service, target.host), target.host.lowercase())
        }

        private fun roleFor(service: String, host: String): String {
            val h = host.trim().trimEnd('.').lowercase()
            fun under(suffix: String) = h == suffix || h.endsWith(".$suffix")
            return when {
                service == "youtube" && under("googlevideo.com") -> "youtube.video"
                service == "youtube" && under("ytimg.com") -> "youtube.thumbnail"
                service == "youtube" && under("googleapis.com") -> "youtube.api"
                service == "discord" && h == "gateway.discord.gg" -> "discord.gateway"
                service == "discord" && (under("discord.media") || h == "cdn.discordapp.com" || h == "media.discordapp.net") -> "discord.media"
                service == "discord" && h == "discord.com" -> "discord.api"
                service == "whatsapp" && (h.startsWith("mmg") || h.startsWith("media") || h == "mmx-ds.cdn.whatsapp.net" || h == "pps.whatsapp.net" || h == "static.whatsapp.net") -> "whatsapp.media"
                service == "whatsapp" && (under("whatsapp.net") || h == "web.whatsapp.com") -> "whatsapp.chat"
                service == "telegram" && (h.startsWith("kws4") || h == "149.154.167.91" || h.startsWith("vesta")) -> "telegram.dc4.chat"
                service == "telegram" && (h.startsWith("zws4")) -> "telegram.dc4.media"
                service == "telegram" && (h.startsWith("kws2") || h == "149.154.167.50" || h == "149.154.167.220") -> "telegram.dc2.chat"
                service == "telegram" && (h.startsWith("zws2")) -> "telegram.dc2.media"
                else -> service
            }
        }
    }
}

/** Keep deadline and traffic limits across VPN sessions, without retaining user traffic. */
internal class ProbeLimits {
    private val deadlines = mutableMapOf<String, Long>()
    private val starts = ArrayDeque<Long>()

    @Synchronized
    fun observe(report: AvailabilityDiagReportDto, now: Long, wall: Long) {
        deadlines.entries.removeAll { it.value <= now }
        for (target in report.targets) {
            if (target.httpStatus != 429 && target.httpStatus != 503) continue
            val delay = retryDelay(target.retryAfter, wall) ?: if (target.httpStatus == 429) 60_000L else continue
            val host = target.host.lowercase()
            deadlines[host] = maxOf(deadlines[host] ?: 0L, now + delay)
        }
    }

    @Synchronized
    fun deadline(host: String?, now: Long) = deadlines[host?.lowercase()]?.takeIf { it > now }

    @Synchronized
    fun hasActiveDeadline(hosts: Collection<String>, now: Long): Boolean {
        deadlines.entries.removeAll { it.value <= now }
        return hosts.any { deadlines[it.lowercase()]?.let { until -> until > now } == true }
    }

    @Synchronized
    fun nextSlot(now: Long, metered: Boolean): Long {
        while (starts.isNotEmpty() && now - starts.first() >= 60_000L) starts.removeFirst()
        val limit = if (metered) 3 else 6
        return if (starts.size < limit) now else starts[starts.size - limit] + 60_000L
    }

    @Synchronized
    fun started(now: Long) {
        starts.addLast(now)
        while (starts.size > 6) starts.removeFirst()
    }

    // Preserve the rule and its configured routing policy. Empty selection must never
    // become a native request for the default list of services.
    fun select(request: AvailabilityDiagRequestDto, scope: ProbeScope?, now: Long): AvailabilityDiagRequestDto? {
        if (request.domainProfiles.isEmpty()) return request.takeIf { scope == null }
        val packs = request.domainProfiles.mapNotNull { pack ->
            val rules = pack.rules.mapNotNull rules@{ rule ->
                if (!rule.enabled || rule.action is DomainRouteAction.Block ||
                    (scope != null && !scope.selects(pack.id, rule))
                ) return@rules null
                val probes = rule.probes.filter {
                    (scope?.host == null || scope.host.equals(it.host, true)) && deadline(it.host, now) == null
                }
                if (probes.isEmpty() && (rule.probes.isNotEmpty() || scope?.host != null ||
                        rule.domains.isEmpty() || deadline(rule.domains.first().removePrefix("*."), now) != null)
                ) return@rules null
                rule.copy(probes = probes)
            }
            if (rules.isEmpty()) null else pack.copy(rules = rules)
        }
        if (packs.isEmpty()) return null
        return request.copy(domainProfiles = packs, focused = request.focused || scope != null)
    }

    companion object {
        val shared = ProbeLimits()

        internal fun retryDelay(raw: String?, wall: Long): Long? {
            val text = raw?.trim()?.takeIf { it.length in 1..40 } ?: return null
            val maxDelayMs = 60 * 60_000L // Cap Retry-After at 1 hour to prevent permanent lockout.
            if (text.all { it in '0'..'9' }) {
                return ((text.toLongOrNull() ?: Long.MAX_VALUE).coerceAtMost(3_600L) * 1_000L)
                    .coerceAtMost(maxDelayMs)
            }
            return try {
                val time = ZonedDateTime.parse(text, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
                (time - wall).coerceIn(0L, maxDelayMs)
            } catch (_: DateTimeParseException) {
                null
            }
        }
    }
}

internal data class PendingCheck(
    val scope: ProbeScope,
    val deadline: Long,
    val attempt: Int,
    val maximum: Int,
    val httpCode: Int? = null,
    val manual: Boolean = false,
)

/** Pure decisions under the scheduler lock. At most one deadline per affected function. */
internal class ServiceRecovery(
    private val limits: ProbeLimits = ProbeLimits.shared,
    private val jitter: (Long) -> Long = { Random.nextLong(it / 5 + 1) },
) {
    private var context: AutoTuneContextFingerprint? = null
    private val pending = linkedMapOf<ProbeScope, PendingCheck>()
    private val exhaustedUntil = mutableMapOf<ProbeScope, Long>()
    private val paused = linkedSetOf<ProbeScope>()
    val pausedScope: ProbeScope? get() = paused.firstOrNull()
    private val accelerated = mutableMapOf<ProbeScope, PendingCheck>()
    private val demand = mutableMapOf<ProbeScope, Long>()
    private val deferred = mutableMapOf<ProbeScope, PendingCheck>()
    var active: PendingCheck? = null
        private set

    fun align(next: AutoTuneContextFingerprint?) {
        if (context == next) return
        context = next
        pending.clear()
        exhaustedUntil.clear()
        paused.clear()
        accelerated.clear()
        demand.clear()
        deferred.clear()
        active = null
    }

    val hasDeferred: Boolean get() = deferred.isNotEmpty()
    fun hasExhausted(now: Long): Boolean = exhaustedUntil.values.any { it > now }

    fun abandon() {
        active = null
    }

    fun resumeAll() = paused.clear()

    fun pause(scope: ProbeScope) {
        paused.add(scope)
        accelerated.remove(scope)
        pending.remove(scope)
        deferred.remove(scope)
        if (active?.scope == scope) active = null
    }

    fun recovered(role: String) {
        accelerated.keys.removeAll { it.role == role }
        pending.keys.removeAll { it.role == role }
        deferred.keys.removeAll { it.role == role }
        exhaustedUntil.keys.removeAll { it.role == role }
        demand.keys.removeAll { it.role == role }
    }

    private fun ProbeScope.covers(other: ProbeScope): Boolean =
        profile == other.profile &&
            service == other.service &&
            when {
                host != null -> host.equals(other.host, ignoreCase = true)
                role == service -> true
                else -> role == other.role
            }

    fun demand(scope: ProbeScope, now: Long, manual: Boolean = false) {
        demand[scope] = now
        if (manual) {
            paused.removeAll { it == scope || scope.covers(it) || it.covers(scope) }
            exhaustedUntil.keys.removeAll { it == scope || scope.covers(it) || it.covers(scope) }
        }
        if (paused.any { it.covers(scope) } ||
            exhaustedUntil.any { (k, until) -> k.covers(scope) && until > now } ||
            active?.scope?.let { it == scope || it.covers(scope) } == true
        ) return
        val old = pending[scope] ?: deferred.remove(scope)
        if (manual && old != null && old.deadline > now) accelerated.putIfAbsent(scope, old)
        val deadline = maxOf(limits.deadline(scope.host, now) ?: now, if (manual) now else old?.deadline ?: now)
        pending[scope] = old?.copy(deadline = deadline, manual = manual || old.manual)
            ?: PendingCheck(scope, deadline, 0, 3, manual = manual)
    }

    fun next(now: Long, metered: Boolean, specific: ProbeScope? = null, manualOnly: Boolean = false): PendingCheck? {
        val slot = limits.nextSlot(now, metered)
        val first = pending.values.asSequence()
            .filter { (specific == null || it.scope == specific || specific.covers(it.scope)) && (!manualOnly || it.manual) }
            .minByOrNull { maxOf(it.deadline, limits.deadline(it.scope.host, now) ?: now) } ?: return null
        return first.copy(deadline = maxOf(slot, first.deadline, limits.deadline(first.scope.host, now) ?: now))
    }

    fun start(check: PendingCheck, now: Long): Boolean {
        if (active != null || check.deadline > now || check.scope !in pending) return false
        if (check.httpCode == null && !check.manual && !recentDemand(check.scope, now)) {
            deferred[check.scope] = check
            pending.remove(check.scope)
            return false
        }
        active = check
        pending.remove(check.scope)
        limits.started(now)
        return true
    }

    private fun recentDemand(scope: ProbeScope, now: Long) =
        demand[scope]?.let { now - it in 0..30_000L } == true

    fun complete(report: AvailabilityDiagReportDto, now: Long, allowBackground: Boolean) {
        val task = active
        active = null
        val original = task?.let { accelerated.remove(it.scope) }
        if (!allowBackground || report.error == "cancelled") return
        if (!report.summary.baseInternetOk || !report.ok) {
            if (task == null || task.scope in paused) return
            when {
                original != null && original.deadline > now -> pending[task.scope] = original
                original != null && original.attempt < 3 -> pending[task.scope] = original.copy(
                    deadline = now + (90_000L shl original.attempt), attempt = original.attempt + 1, maximum = 3,
                )
                original != null -> exhaustedUntil[task.scope] = now + 10 * 60_000L
                report.error == "no_selected_targets" -> deferred[task.scope] = task
                task.attempt < 3 -> pending[task.scope] = task.copy(
                    deadline = now + (90_000L shl task.attempt), attempt = task.attempt + 1, maximum = 3,
                )
                else -> exhaustedUntil[task.scope] = now + 10 * 60_000L
            }
            return
        }
        val targets = report.targets.filter { it.category != "reference" }
        if (task == null) {
            for (target in targets) {
                val scope = ProbeScope.from(target) ?: continue
                if (target.httpStatus == 429 || target.httpStatus in 500..599) {
                    if (paused.none { it.covers(scope) } &&
                        exhaustedUntil.none { (k, until) -> k.covers(scope) && until > now } &&
                        pending.keys.none { it == scope || (it.host != null && it.covers(scope)) }
                    ) {
                        retry(PendingCheck(scope, now, 0, 2), target, now)
                    }
                } else if (target.passed()) {
                    pending.remove(scope)
                }
            }
            return
        }
        val failed = targets.filter { task.scope.matches(it) }.firstOrNull { !it.passed() }
        if (failed == null) return
        if (original != null && failed.httpStatus != 429 && failed.httpStatus !in 500..599 &&
            retryable(failed)
        ) {
            if (original.deadline > now) pending[task.scope] = original
            else retry(original, failed, now)
        } else retry(task, failed, now)
    }

    private fun retryable(target: ServiceTargetReportDto) =
        target.status != ServiceCheckStatus.CERT_MITM && target.status != ServiceCheckStatus.WAF_BLOCKED &&
            target.rootCause != BlockRootCause.SERVICE_ACCESS_DENIED && target.httpStatus !in setOf(401, 403, 407)

    private fun retry(task: PendingCheck, failed: ServiceTargetReportDto, now: Long) {
        if (!retryable(failed) || paused.any { it.covers(task.scope) }) return
        val http = failed.httpStatus?.takeIf { it == 429 || it in 500..599 }
        val delays = if (http == null) listOf(5_000L, 20_000L, 60_000L) else listOf(60_000L, 180_000L)
        val scope = if (http != null) ProbeScope.from(failed) ?: task.scope else task.scope
        if (paused.any { it.covers(scope) } ||
            exhaustedUntil.any { (k, until) -> k.covers(scope) && until > now }
        ) return
        val delay = delays.getOrNull(task.attempt)
        val server = limits.deadline(failed.host, now)
        if (delay == null || (server != null && server - now > 30 * 60_000L)) {
            exhaustedUntil[scope] = maxOf(now + 10 * 60_000L, server ?: now)
            return
        }
        val deadline = maxOf(server ?: 0L, now + delay + jitter(delay))
        pending[scope] = PendingCheck(scope, deadline, task.attempt + 1, delays.size, http)
    }
}

/**
 * Keep the previous binding for the first minute after replacement. A successful
 * application transfer closes the trial. Only restore keys still owned by it.
 * The caller serializes these decisions with the scheduler.
 */
internal class RouteTrials {
    private data class Trial(
        val context: AutoTuneContextFingerprint,
        val previous: LearnedNetworkStrategy,
        val candidate: LearnedNetworkStrategy,
        val until: Long,
    )

    private data class Hold(
        val context: AutoTuneContextFingerprint,
        val scope: ProbeScope,
        val key: String,
        val binding: ResolvedDomainStrategy?,
        val mode: TcpDesyncMode?,
        val rttMs: Int?,
        val untilMonoMs: Long,
    )

    private val pending = mutableMapOf<ProbeScope, Trial>()
    private val stabilized = mutableMapOf<String, Hold>()

    fun clear() {
        pending.clear()
        stabilized.clear()
    }

    fun applied(
        context: AutoTuneContextFingerprint,
        previous: LearnedNetworkStrategy?,
        candidate: LearnedNetworkStrategy,
        scopes: Set<ProbeScope>,
        now: Long,
    ) {
        pending.entries.removeAll { it.value.context != context || it.value.until <= now }
        stabilized.entries.removeAll { it.value.context != context || it.value.untilMonoMs <= now }
        if (previous == null || previous.tuningContext != candidate.tuningContext) return
        val trial = Trial(context, previous, candidate, now + 60_000L)
        for (scope in scopes) {
            if (scope.role != scope.service && scope.host == null) continue
            val key = binding(scope)
            val base = key.substringBefore('@')
            val mode = scope.host ?: scope.service
            val old = previous.resolvedServiceStrategies[key]
            val new = candidate.resolvedServiceStrategies[key]
            val changed = old?.copy(rttMs = null, detail = null) != new?.copy(rttMs = null, detail = null) ||
                previous.categoryModes[mode] != candidate.categoryModes[mode] ||
                previous.preferredAddresses[scope.host] != candidate.preferredAddresses[scope.host]
            if (!changed) continue
            stabilized[key] = Hold(
                context = context,
                scope = scope,
                key = key,
                binding = new,
                mode = candidate.categoryModes[mode],
                rttMs = new?.rttMs,
                untilMonoMs = now + HOLD_AFTER_REPLACE_MS,
            )
            if (key !in previous.resolvedServiceStrategies && base !in previous.resolvedServiceStrategies &&
                scope.service !in previous.categoryModes && scope.host !in previous.categoryModes
            ) continue
            pending[scope] = trial
        }
    }

    /** Avoid flapping back within the stabilization window unless the held route failed or is much slower. */
    fun stabilize(
        context: AutoTuneContextFingerprint,
        previous: LearnedNetworkStrategy?,
        candidate: LearnedNetworkStrategy,
        report: AvailabilityDiagReportDto,
        now: Long,
    ): LearnedNetworkStrategy {
        stabilized.entries.removeAll { it.value.context != context || it.value.untilMonoMs <= now }
        if (previous == null || previous.tuningContext != candidate.tuningContext || stabilized.isEmpty()) {
            return candidate
        }
        var nextBindings = candidate.resolvedServiceStrategies
        var nextModes = candidate.categoryModes
        val iter = stabilized.entries.iterator()
        while (iter.hasNext()) {
            val hold = iter.next().value
            val matching = report.targets.filter { hold.scope.matches(it) }
            if (matching.isEmpty()) continue
            if (matching.any { !it.passed() }) {
                iter.remove()
                continue
            }
            val modeKey = hold.scope.host ?: hold.scope.service
            val prevBinding = previous.resolvedServiceStrategies[hold.key]
            val newBinding = nextBindings[hold.key]
            val prevMode = previous.categoryModes[modeKey]
            val newMode = nextModes[modeKey]
            if (prevBinding?.copy(rttMs = null, detail = null) == newBinding?.copy(rttMs = null, detail = null) &&
                prevMode == newMode
            ) {
                continue
            }
            val heldStratMode = prevBinding?.desyncMode?.takeIf { it != TcpDesyncMode.AUTO }
                ?: prevMode?.takeIf { it != TcpDesyncMode.AUTO }
            val canHold = when {
                prevBinding != null && prevBinding.method == DomainStrategyMethod.DIRECT &&
                    matching.all { it.status == ServiceCheckStatus.OK_DIRECT } -> true
                heldStratMode != null -> {
                    val nonDirectTargets = matching.filter { it.status != ServiceCheckStatus.OK_DIRECT }
                    val targetsToCheck = nonDirectTargets.ifEmpty { matching }
                    targetsToCheck.all { target ->
                        val heldRtt = target.strategies
                            .filter { it.ok && heldStratMode.matchesRustStrategy(it.strategy) }
                            .mapNotNull { it.tlsRttMs ?: Int.MAX_VALUE }
                            .minOrNull()
                        val bestRtt = target.tlsRttMs ?: target.tcpRttMs
                        heldRtt != null && (bestRtt == null || heldRtt <= bestRtt + FLAP_RTT_TOLERANCE_MS)
                    }
                }
                else -> false
            }
            if (canHold) {
                if (prevBinding != null) nextBindings = nextBindings + (hold.key to prevBinding)
                if (prevMode != null) {
                    nextModes = nextModes + (modeKey to prevMode)
                } else {
                    nextModes = nextModes - modeKey
                }
            } else {
                iter.remove()
            }
        }
        val nextMss = AutonomousStrategyPlanner.requiredTcpMssForMode(candidate.desyncMode)
        return candidate.copy(
            resolvedServiceStrategies = nextBindings,
            categoryModes = nextModes,
            tcpMss = nextMss,
        )
    }

    private companion object {
        const val HOLD_AFTER_REPLACE_MS = 120_000L
        const val FLAP_RTT_TOLERANCE_MS = 150
    }

    fun confirmed(role: String) {
        pending.keys.removeAll { it.role == role }
    }

    fun regression(
        context: AutoTuneContextFingerprint,
        scope: ProbeScope,
        current: LearnedNetworkStrategy,
        now: Long,
    ): LearnedNetworkStrategy? {
        val trial = pending.remove(scope) ?: return null
        if (trial.context != context || now >= trial.until || current.tuningContext != trial.candidate.tuningContext) return null
        val key = binding(scope)
        val mode = scope.host ?: scope.service
        if (current.resolvedServiceStrategies[key] != trial.candidate.resolvedServiceStrategies[key] ||
            current.categoryModes[mode] != trial.candidate.categoryModes[mode] ||
            current.preferredAddresses[scope.host] != trial.candidate.preferredAddresses[scope.host]
        ) return null
        fun <V> Map<String, V>.restore(old: Map<String, V>, name: String) =
            if (name in old) this + (name to old.getValue(name)) else this - name
        val old = trial.previous
        val restoredMss = AutonomousStrategyPlanner.requiredTcpMssForMode(current.desyncMode)
        return current.copy(
            resolvedServiceStrategies = current.resolvedServiceStrategies.restore(old.resolvedServiceStrategies, key),
            categoryModes = current.categoryModes.restore(old.categoryModes, mode),
            tcpMss = restoredMss,
            preferredAddresses = scope.host?.let { current.preferredAddresses.restore(old.preferredAddresses, it) }
                ?: current.preferredAddresses,
            serviceStatuses = current.serviceStatuses - scope.service - key.substringBefore('@'),
        )
    }

    private fun binding(scope: ProbeScope) =
        scope.profile + ":" + scope.service + (scope.host?.let { "@$it" } ?: "")
}

internal fun ServiceTargetReportDto.passed() =
    status != ServiceCheckStatus.SERVICE_UNAVAILABLE && !AutonomousStrategyPlanner.isBlockedStatus(status)
