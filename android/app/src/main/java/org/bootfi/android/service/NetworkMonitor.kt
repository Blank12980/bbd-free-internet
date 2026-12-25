package org.bootfi.android.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkStateDto
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure helper classifying routable IPv4 availability without treating APIPA link-local `169.254.0.0/16`
 * or loopback/unspecified addresses without a default route as working internet IPv4 (`BUG-027`).
 */
object Ipv4LinkDetector {
    fun hasRoutableIpv4(
        addresses: List<InetAddress>,
        hasDefaultIpv4Route: Boolean,
    ): Boolean {
        val hasRoutableAddr = addresses.any { addr ->
            addr is Inet4Address &&
                !addr.isLinkLocalAddress &&
                !addr.isLoopbackAddress &&
                !addr.isAnyLocalAddress &&
                !addr.isMulticastAddress
        }
        return hasRoutableAddr && hasDefaultIpv4Route
    }
}

/**
 * Pure helper classifying global routable IPv6 availability without treating link-local `fe80::/64`
 * or unique local `fc00::/7` (ULA) as functional internet IPv6.
 */
object Ipv6LinkDetector {
    fun hasGlobalRoutableIpv6(
        addresses: List<InetAddress>,
        hasDefaultIpv6Route: Boolean,
    ): Boolean {
        val hasGlobalAddr = addresses.any { addr ->
            addr is Inet6Address &&
                !addr.isLinkLocalAddress &&
                !addr.isLoopbackAddress &&
                !addr.isSiteLocalAddress &&
                !addr.isAnyLocalAddress &&
                !addr.isMulticastAddress &&
                ((addr.address[0].toInt() and 0xfe) != 0xfc)
        }
        return hasGlobalAddr && hasDefaultIpv6Route
    }
}

/**
 * Pure helper classifying Android Private DNS mode without leaking raw identifiers.
 */
object PrivateDnsDetector {
    fun detectMode(isPrivateDnsActive: Boolean, serverName: String?): String = when {
        !isPrivateDnsActive -> "off"
        !serverName.isNullOrBlank() -> "strict"
        else -> "opportunistic"
    }

    fun hashIdentity(transport: String, netHandle: Long, dnsSignature: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$transport:$netHandle:$dnsSignature".toByteArray())
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }
}

/**
 * Pure JVM-testable network identity and continuity classifier (`B10`, `T10`).
 * Normalizes DNS ordering, ignores secondary-network churn when primary link holds,
 * and avoids recording SSID/BSSID/location or raw IP addresses.
 */
data class PhysicalLinkObservation(
    val primaryHandle: Long,
    val transport: String,
    val hasIpv4: Boolean,
    val hasIpv6: Boolean,
    val hasNat64: Boolean,
    val isMetered: Boolean,
    val captivePortal: Boolean,
    val privateDnsMode: String,
    val privateDnsServer: String?,
    val dnsServers: List<String>,
)

data class ClassifiedNetworkTransition(
    val changed: Boolean,
    val generation: Long,
    val signature: String,
    val normalizedDns: List<String>,
    val dto: NetworkStateDto,
    val confidence: NetworkConfidence,
)

object NetworkIdentityClassifier {
    fun normalizeDns(dnsServers: List<String>): List<String> =
        dnsServers.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct().sorted()

    fun classify(
        obs: PhysicalLinkObservation,
        prevSignature: String?,
        prevPrimaryHandle: Long?,
        prevTransport: String?,
        currentGeneration: Long,
    ): ClassifiedNetworkTransition {
        val normalizedDns = normalizeDns(obs.dnsServers)
        val dnsSig = normalizedDns.joinToString(",")
        val pdnsServerNorm = obs.privateDnsServer?.trim()?.lowercase().orEmpty()
        val identity = PrivateDnsDetector.hashIdentity(obs.transport, obs.primaryHandle, dnsSig)
        val sig = "$identity|${obs.hasIpv4}|${obs.hasIpv6}|${obs.hasNat64}|${obs.isMetered}|" +
            "${obs.captivePortal}|${obs.privateDnsMode}|$pdnsServerNorm|$dnsSig"
        val changed = sig != prevSignature
        val nextGen = if (changed) currentGeneration + 1L else currentGeneration
        val confidence = when {
            obs.transport == "none" || (!obs.hasIpv4 && !obs.hasIpv6) -> NetworkConfidence.UNVERIFIED
            prevPrimaryHandle != null && prevPrimaryHandle == obs.primaryHandle && prevTransport == obs.transport ->
                NetworkConfidence.CONTINUOUS_LINK
            else -> NetworkConfidence.SIMILAR_HYPOTHESIS
        }
        val dto = NetworkStateDto(
            generation = nextGen,
            identity = identity,
            transport = obs.transport,
            hasIpv4 = obs.hasIpv4,
            hasIpv6 = obs.hasIpv6,
            hasNat64 = obs.hasNat64,
            isMetered = obs.isMetered,
            captivePortal = obs.captivePortal,
            privateDnsMode = obs.privateDnsMode,
            privateDnsServer = obs.privateDnsServer,
            dnsServers = normalizedDns,
        )
        return ClassifiedNetworkTransition(
            changed = changed,
            generation = nextGen,
            signature = sig,
            normalizedDns = normalizedDns,
            dto = dto,
            confidence = confidence,
        )
    }
}

/**
 * Pure JVM-testable competing VPN detector filtering out inactive carrier IMS/VoWiFi IPsec tunnels.
 */
object OtherVpnDetector {
    fun isCompetingVpnActive(
        ownVpnActive: Boolean,
        activeNetworkHasVpnTransport: Boolean,
        activeNetworkHasInternetCapability: Boolean,
        vpnPrepareIntentRequired: Boolean,
    ): Boolean = !ownVpnActive &&
        activeNetworkHasVpnTransport &&
        activeNetworkHasInternetCapability &&
        vpnPrepareIntentRequired
}

/**
 * Pure JVM-testable physical network candidate selector when `activeNetwork` is a VPN interface.
 * Prefers validated, non-suspended, unrestricted links in deterministic transport priority order.
 */
data class CandidateNetworkInfo(
    val handle: Long,
    val transport: String,
    val isVpn: Boolean,
    val hasInternet: Boolean,
    val hasValidated: Boolean,
    val isNotSuspended: Boolean,
    val isNotRestricted: Boolean,
    val isNotMetered: Boolean,
    val hasRoutableIp: Boolean = true,
)

object PhysicalNetworkSelector {
    private fun transportRank(transport: String): Int = when (transport.trim().lowercase()) {
        "ethernet" -> 0
        "wifi" -> 1
        "cellular" -> 2
        else -> 3
    }

    fun selectBest(candidates: List<CandidateNetworkInfo>): Long? = candidates
        .asSequence()
        .filter { !it.isVpn && it.hasInternet && it.isNotSuspended && it.hasRoutableIp }
        .sortedWith(
            compareBy<CandidateNetworkInfo>(
                { !it.hasValidated },
                { !it.isNotSuspended },
                { !it.isNotRestricted },
                { transportRank(it.transport) },
                { !it.isNotMetered },
                { it.handle },
            ),
        )
        .firstOrNull()
        ?.handle
}

/**
 * Tracks underlying physical networks independently of Compose UI with 1000ms debounce,
 * excluding VPN interfaces themselves.
 */
class NetworkMonitor(
    context: Context,
    private val scope: CoroutineScope,
    private val isOwnVpnActive: () -> Boolean = { false },
    private val onNetworkChanged: (NetworkStateDto, Array<Network>?) -> Unit,
) {
    private val appContext = context.applicationContext
    private val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val generation = AtomicLong(1L)
    private val debounceLock = Any()
    private val refreshLock = Any()
    private var debounceJob: Job? = null
    private var lastSignature: String? = null
    private var lastPrimaryHandle: Long? = null
    private var lastTransport: String? = null

    private val _state = MutableStateFlow(NetworkStateDto())
    val state: StateFlow<NetworkStateDto> = _state.asStateFlow()

    private val _hasOtherActiveVpn = MutableStateFlow(false)
    val hasOtherActiveVpn: StateFlow<Boolean> = _hasOtherActiveVpn.asStateFlow()

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = scheduleRefresh()
        override fun onLost(network: Network) = scheduleRefresh()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (isOwnVpnActive() && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            scheduleRefresh()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (isOwnVpnActive() &&
                cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            ) {
                return
            }
            scheduleRefresh()
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(request, callback) }
        scope.launch { refreshNow() }
    }

    fun stop() {
        synchronized(debounceLock) {
            debounceJob?.cancel()
            debounceJob = null
        }
        runCatching { cm.unregisterNetworkCallback(callback) }
    }

    fun currentUnderlyingNetworks(): Array<Network>? =
        findBestPhysicalNetwork()?.let { arrayOf(it) }

    private fun scheduleRefresh() {
        synchronized(debounceLock) {
            debounceJob?.cancel()
            debounceJob = scope.launch {
                delay(1_000L)
                refreshNow()
            }
        }
    }

    fun refreshNow() {
        var emitChanged: Pair<NetworkStateDto, Array<Network>?>? = null
        synchronized(refreshLock) {
            val physicalNetwork = findBestPhysicalNetwork()
            val caps = physicalNetwork?.let { cm.getNetworkCapabilities(it) }
            val linkProps = physicalNetwork?.let { cm.getLinkProperties(it) }

            val linkAddresses = linkProps?.linkAddresses?.map { it.address }.orEmpty()
            val hasDefaultIpv4Route = linkProps?.routes?.any {
                it.isDefaultRoute && it.destination.address is Inet4Address
            } ?: false
            val rawHasIpv4 = Ipv4LinkDetector.hasRoutableIpv4(linkAddresses, hasDefaultIpv4Route)
            val hasDefaultIpv6Route = linkProps?.routes?.any {
                it.isDefaultRoute && it.destination.address is Inet6Address
            } ?: false
            val rawHasIpv6 = Ipv6LinkDetector.hasGlobalRoutableIpv6(linkAddresses, hasDefaultIpv6Route)
            val hasInternetCap = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            val isNotSuspended = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) == true

            val transport = when {
                physicalNetwork == null || caps == null -> "none"
                !hasInternetCap || !isNotSuspended || (!rawHasIpv4 && !rawHasIpv6) -> "none"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }

            val isOffline = transport == "none"
            val hasIpv4 = if (isOffline) false else rawHasIpv4
            val hasIpv6 = if (isOffline) false else rawHasIpv6
            val hasNat64 = if (isOffline) {
                false
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                linkProps?.nat64Prefix != null
            } else {
                false
            }
            val isMetered = if (isOffline) {
                false
            } else {
                !(caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) ?: true)
            }
            val captivePortal = if (isOffline) {
                false
            } else {
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) ?: false
            }
            val pdnsServer = if (isOffline) null else linkProps?.privateDnsServerName
            val pdnsMode = if (isOffline) {
                "off"
            } else {
                PrivateDnsDetector.detectMode(
                    linkProps?.isPrivateDnsActive ?: false,
                    pdnsServer,
                )
            }
            val dnsServers = if (isOffline) {
                emptyList()
            } else {
                linkProps?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') }.orEmpty()
            }

            _hasOtherActiveVpn.value = detectOtherActiveVpn(appContext, isOwnVpnActive())

            val netHandle = if (isOffline) 0L else (physicalNetwork?.networkHandle ?: 0L)
            val effectiveUnderlying = if (isOffline) null else physicalNetwork
            val res = NetworkIdentityClassifier.classify(
                obs = PhysicalLinkObservation(
                    primaryHandle = netHandle,
                    transport = transport,
                    hasIpv4 = hasIpv4,
                    hasIpv6 = hasIpv6,
                    hasNat64 = hasNat64,
                    isMetered = isMetered,
                    captivePortal = captivePortal,
                    privateDnsMode = pdnsMode,
                    privateDnsServer = pdnsServer,
                    dnsServers = dnsServers,
                ),
                prevSignature = lastSignature,
                prevPrimaryHandle = lastPrimaryHandle,
                prevTransport = lastTransport,
                currentGeneration = generation.get(),
            )
            if (res.changed) {
                lastSignature = res.signature
                lastPrimaryHandle = netHandle
                lastTransport = transport
                generation.set(res.generation)
                _state.value = res.dto
                emitChanged = res.dto to effectiveUnderlying?.let { arrayOf(it) }
            }
        }
        emitChanged?.let { (dto, underlying) ->
            onNetworkChanged(dto, underlying)
        }
    }

    private fun findBestPhysicalNetwork(): Network? = selectPhysicalNetwork(cm)

    companion object {
        private fun hasRoutableLinkIp(linkProps: LinkProperties?): Boolean {
            if (linkProps == null) return false
            val addrs = linkProps.linkAddresses.map { it.address }
            val hasV4Route = linkProps.routes.any { it.isDefaultRoute && it.destination.address is Inet4Address }
            val hasV6Route = linkProps.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address }
            return Ipv4LinkDetector.hasRoutableIpv4(addrs, hasV4Route) ||
                Ipv6LinkDetector.hasGlobalRoutableIpv6(addrs, hasV6Route)
        }

        fun selectPhysicalNetwork(cm: ConnectivityManager): Network? {
            val active = cm.activeNetwork
            if (active != null) {
                val activeCaps = cm.getNetworkCapabilities(active)
                val activeLink = cm.getLinkProperties(active)
                if (activeCaps != null &&
                    !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) &&
                    hasRoutableLinkIp(activeLink)
                ) {
                    return active
                }
            }
            @Suppress("DEPRECATION")
            val all = cm.allNetworks.toList()
            val candidates = all.mapNotNull { net ->
                val c = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
                val linkProps = cm.getLinkProperties(net)
                val transport = when {
                    c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    else -> "other"
                }
                CandidateNetworkInfo(
                    handle = net.networkHandle,
                    transport = transport,
                    isVpn = c.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    hasInternet = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                    hasValidated = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    isNotSuspended = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED),
                    isNotRestricted = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED),
                    isNotMetered = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                    hasRoutableIp = hasRoutableLinkIp(linkProps),
                )
            }
            val bestHandle = PhysicalNetworkSelector.selectBest(candidates) ?: return null
            return all.firstOrNull { it.networkHandle == bestHandle }
        }
        fun detectOtherActiveVpn(context: Context, ownVpnActive: Boolean): Boolean {
            if (ownVpnActive) return false
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val activeNet = cm.activeNetwork
            val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
            val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            val hasInternet = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            val prepareRequired = runCatching { VpnService.prepare(context) != null }.getOrDefault(false)
            return OtherVpnDetector.isCompetingVpnActive(
                ownVpnActive = ownVpnActive,
                activeNetworkHasVpnTransport = hasVpn,
                activeNetworkHasInternetCapability = hasInternet,
                vpnPrepareIntentRequired = prepareRequired,
            )
        }
    }
}
