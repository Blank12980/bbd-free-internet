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
 * Pure helper classifying global routable IPv6 availability without treating link-local `fe80::/64`
 * as functional internet IPv6.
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
                !addr.isMulticastAddress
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
        val identity = PrivateDnsDetector.hashIdentity(obs.transport, obs.primaryHandle, dnsSig)
        val sig = "$identity|${obs.hasIpv4}|${obs.hasIpv6}|${obs.hasNat64}|${obs.isMetered}|" +
            "${obs.captivePortal}|${obs.privateDnsMode}|$dnsSig"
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
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
            scheduleRefresh()

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
            scheduleRefresh()
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(request, callback) }
        refreshNow()
    }

    fun stop() {
        debounceJob?.cancel()
        runCatching { cm.unregisterNetworkCallback(callback) }
    }

    fun currentUnderlyingNetworks(): Array<Network>? =
        findBestPhysicalNetwork()?.let { arrayOf(it) }

    private fun scheduleRefresh() {
        debounceJob?.cancel()
        debounceJob = scope.launch {
            delay(1_000L)
            refreshNow()
        }
    }

    fun refreshNow() {
        val physicalNetwork = findBestPhysicalNetwork()
        val caps = physicalNetwork?.let { cm.getNetworkCapabilities(it) }
        val linkProps = physicalNetwork?.let { cm.getLinkProperties(it) }

        val transport = when {
            caps == null -> "other"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }

        val linkAddresses = linkProps?.linkAddresses?.map { it.address }.orEmpty()
        val hasIpv4 = linkAddresses.any { it is Inet4Address }
        val hasDefaultIpv6Route = linkProps?.routes?.any {
            it.isDefaultRoute && it.destination.address is Inet6Address
        } ?: false
        val hasIpv6 = Ipv6LinkDetector.hasGlobalRoutableIpv6(linkAddresses, hasDefaultIpv6Route)
        val hasNat64 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            linkProps?.nat64Prefix != null
        } else {
            false
        }
        val isMetered = !(caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) ?: true)
        val captivePortal =
            caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) ?: false
        val pdnsServer = linkProps?.privateDnsServerName
        val pdnsMode = PrivateDnsDetector.detectMode(
            linkProps?.isPrivateDnsActive ?: false,
            pdnsServer,
        )
        val dnsServers = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()

        _hasOtherActiveVpn.value = detectOtherActiveVpn(appContext, isOwnVpnActive())

        val netHandle = physicalNetwork?.networkHandle ?: 0L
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
            val underlying = physicalNetwork?.let { arrayOf(it) }
            onNetworkChanged(res.dto, underlying)
        }
    }

    private fun findBestPhysicalNetwork(): Network? {
        val active = cm.activeNetwork
        if (active != null) {
            val activeCaps = cm.getNetworkCapabilities(active)
            if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return active
            }
        }
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstOrNull { net ->
            val c = cm.getNetworkCapabilities(net)
            c != null &&
                !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
    }

    companion object {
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
