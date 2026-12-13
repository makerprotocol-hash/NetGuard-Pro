package com.example.scanner

import android.content.Context
import android.os.Build
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.CveDao
import com.example.data.remote.ExternalIntelClient
import com.example.model.BluetoothDeviceInfo
import com.example.model.ConnectedDeviceDetail
import com.example.model.CveMatch
import com.example.model.DiscoveredHost
import com.example.model.HeaderStatus
import com.example.model.HttpHeaderCheck
import com.example.model.HttpHeadersAudit
import com.example.model.MdnsServiceInfo
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RouterAuditInfo
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScannerSettings
import com.example.model.SslInfo
import com.example.model.UpnpDeviceInfo
import com.example.model.WifiFingerprint
import com.example.security.RootAccessManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class ScanProgressUpdate(
    val phaseLabel: String,
    val progress: Float,
    val discoveredPort: PortResult? = null,
    val discoveredHost: DiscoveredHost? = null
)

class NetworkScannerEngine(
    context: Context,
    private val cveDao: CveDao,
    private val seeder: AssetCatalogSeeder,
    private val intelClient: ExternalIntelClient
) {
    private val appContext = context.applicationContext
    private val localModules = LocalNetworkModules(appContext)
    private val ouiRepository by lazy {
        val db = com.example.data.local.NetGuardDatabase.getInstance(appContext)
        OuiLookupRepository(db.ouiDao(), seeder, intelClient)
    }

    private suspend inline fun <T> safeStep(fallback: T, crossinline block: suspend () -> T): T {
        return try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            fallback
        }
    }

    suspend fun scanRouterAndLanSnapshot(
        settings: ScannerSettings,
        onProgress: suspend (ScanProgressUpdate) -> Unit
    ): ScanReport = withContext(Dispatchers.IO) {
        onProgress(ScanProgressUpdate("Detecting router & active LAN subnet...", 0.05f))
        val detectedSubnet = safeStep(null) { NetworkToolsRunner.detectActiveLanSubnet(appContext) }
        val wifi = safeStep(null) { localModules.captureWifiFingerprint() }
        val gwSubnet = wifi?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" && "." in it }
            ?.let { gw -> "${gw.substringBeforeLast(".")}.0/24" }
        val localSubnet = wifi?.localIp?.takeIf { isPrivateIpv4(it) }
            ?.let { ip -> "${ip.substringBeforeLast(".")}.0/24" }
        if (detectedSubnet == null && gwSubnet == null && localSubnet == null && wifi?.connected != true) {
            throw IllegalStateException("No active Wi-Fi or private LAN connection detected. Connect to Wi-Fi to map router & devices.")
        }
        val targetSubnet = detectedSubnet
            ?: gwSubnet
            ?: localSubnet
            ?: throw IllegalStateException("Unable to determine local LAN subnet. Check Wi-Fi connection and Location permissions.")
        val routerScanSettings = settings.copy(
            maxSubnetHosts = 254,
            modules = settings.modules.copy(
                hostDiscovery = true,
                portScanner = true,
                bannerGrab = true,
                wifiFingerprint = true,
                upnpDiscovery = true,
                mdnsDiscovery = true,
                bluetoothScan = true,
                routerAudit = true,
                cveCorrelation = true
            )
        )
        runFullScan(
            rawTarget = targetSubnet,
            profile = ScanProfile.QUICK,
            settings = routerScanSettings,
            onProgress = onProgress
        )
    }

    suspend fun runFullScan(
        rawTarget: String,
        profile: ScanProfile,
        settings: ScannerSettings,
        onProgress: suspend (ScanProgressUpdate) -> Unit
    ): ScanReport = withContext(Dispatchers.IO) {
        val startedAt = System.currentTimeMillis()
        safeStep(Unit) { seeder.ensureCveSeeded() }
        safeStep(Unit) { ouiRepository.ensureInitialized() }
        val serviceMap = safeStep(emptyMap<Int, String>()) { seeder.getServiceMap() }

        val parsedTarget = normalizeScanTarget(rawTarget, settings.lastTarget.ifBlank { "192.168.1.1" })
        val cleanTarget = parsedTarget.host
        val cidrOrHost = parsedTarget.cidr ?: cleanTarget

        onProgress(ScanProgressUpdate("Resolving target & sweeping LAN subnet...", 0.06f))
        val targetIps = safeStep(listOf(cleanTarget)) {
            expandTargetHosts(cidrOrHost, settings.modules.hostDiscovery, settings.maxSubnetHosts.coerceIn(64, 254))
        }
        val primaryIp = targetIps.firstOrNull() ?: runCatching {
            InetAddress.getByName(cleanTarget).hostAddress ?: cleanTarget
        }.getOrDefault(cleanTarget)

        // If user scans a single private/router IP (like 192.168.1.1), also sweep the active /24 LAN
        // so all connected phones, laptops, TVs, and IoT devices are discovered automatically.
        val sweepIps = if (targetIps.size <= 1 && settings.modules.hostDiscovery && isPrivateIpv4(primaryIp)) {
            val activeLan = safeStep(null) { NetworkToolsRunner.detectActiveLanSubnet(appContext) }
                ?: "${primaryIp.substringBeforeLast(".")}.0/24"
            val expandedLan = expandTargetHosts(activeLan, true, 254)
            (listOf(primaryIp) + expandedLan).distinct()
        } else {
            targetIps
        }

        val (initialArpMap, initialRootUsed) = safeStep(emptyMap<String, String>() to false) {
            readArpCacheBestEffort(settings.useRootMode)
        }
        val (discoveredHostsRaw, netbiosMap) = safeStep(emptyList<DiscoveredHost>() to emptyMap<String, String>()) {
            discoverLiveHosts(
                ips = sweepIps,
                arpMap = initialArpMap,
                timeoutMs = settings.timeoutMs,
                useRootMode = settings.useRootMode,
                onProgress = onProgress
            )
        }

        // Harvest ARP/Neighbor cache AFTER the subnet sweep so phones that ignored ICMP/TCP but replied to L2 ARP are captured!
        runCatching { kotlinx.coroutines.delay(80L) }
        val (postSweepArpMap, postRootUsed) = safeStep(emptyMap<String, String>() to false) {
            readArpCacheBestEffort(settings.useRootMode)
        }
        val arpMap = (initialArpMap + postSweepArpMap).toMutableMap()
        val rootArpUsed = initialRootUsed || postRootUsed

        val existingIps = discoveredHostsRaw.map { it.ip }.toSet()
        val arpOnlyHosts = postSweepArpMap.entries
            .filter { (ip, mac) ->
                ip !in existingIps && mac.isNotBlank() && (sweepIps.size > 1 || isSameSubnet24(ip, primaryIp))
            }
            .map { (ip, mac) ->
                DiscoveredHost(
                    ip = ip,
                    hostname = netbiosMap[ip] ?: runCatching { InetAddress.getByName(ip).canonicalHostName }.getOrDefault(ip),
                    mac = mac,
                    reachableVia = "ARP Neighbor",
                    ttl = null,
                    rttMs = 0L
                )
            }

        val hosts = (discoveredHostsRaw + arpOnlyHosts).map { h ->
            val resolvedMac = h.mac.ifBlank { arpMap[h.ip].orEmpty() }
            val resolvedName = netbiosMap[h.ip] ?: h.hostname
            h.copy(mac = resolvedMac, hostname = resolvedName)
        }

        val scanIp = if (parsedTarget.cidr != null) {
            hosts.firstOrNull { it.ip.endsWith(".1") }?.ip ?: hosts.firstOrNull()?.ip ?: primaryIp
        } else {
            primaryIp
        }

        val portsToScan = (resolvePortList(profile, settings) + listOfNotNull(parsedTarget.explicitPort)).distinct()
        onProgress(ScanProgressUpdate("Scanning ${portsToScan.size} TCP ports on $scanIp...", 0.18f))

        val portResults = if (settings.modules.portScanner) {
            safeStep(emptyList()) {
                scanTcpPorts(
                    ip = scanIp,
                    ports = portsToScan,
                    timeoutMs = settings.timeoutMs,
                    concurrency = settings.maxConcurrency,
                    retryCount = settings.portRetryCount,
                    serviceMap = serviceMap,
                    grabBanners = settings.modules.bannerGrab,
                    onProgress = onProgress
                )
            }
        } else emptyList()

        // Enrich open ports with CVE correlations
        val enrichedPorts = if (settings.modules.cveCorrelation) {
            onProgress(ScanProgressUpdate("Correlating open services with CVE database...", 0.56f))
            safeStep(portResults) { correlateCves(portResults) }
        } else portResults

        val openPortNums = enrichedPorts.filter { it.state == PortState.OPEN }.map { it.port }.toSet()

        onProgress(ScanProgressUpdate("Running SSL/TLS, HTTP Headers, DNS & Local Audits...", 0.68f))

        coroutineScope {
            val sslDeferred = async {
                safeStep(emptyList<SslInfo>()) {
                    if (!settings.modules.sslChecker) emptyList()
                    else {
                        val tlsPorts = listOf(443, 8443, 465, 993, 995).filter { it in openPortNums }
                        val portsToAudit = if (tlsPorts.isNotEmpty()) tlsPorts
                        else if (!cleanTarget.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d+)?$"))) listOf(443) else emptyList()
                        portsToAudit.mapNotNull { p -> inspectSslTls(cleanTarget, scanIp, p) }
                    }
                }
            }

            val headersDeferred = async {
                safeStep(emptyList<HttpHeadersAudit>()) {
                    if (!settings.modules.httpHeaders) emptyList()
                    else {
                        val webPorts = listOf(443, 8443, 80, 8080).filter { it in openPortNums }
                        val auditPorts = if (webPorts.isNotEmpty()) webPorts
                        else if (!cleanTarget.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d+)?$"))) listOf(443, 80) else emptyList()
                        auditPorts.take(2).mapNotNull { p -> inspectHttpHeaders(cleanTarget, scanIp, p, settings.userAgent) }
                    }
                }
            }

            val dnsDeferred = async {
                safeStep(null) {
                    if (!settings.modules.dnsResolver) null
                    else intelClient.resolveDnsOverHttps(cleanTarget)
                }
            }

            val wifiDeferred = async {
                safeStep(null) {
                    if (!settings.modules.wifiFingerprint) null
                    else localModules.captureWifiFingerprint()
                }
            }

            val bleDeferred = async {
                safeStep(emptyList<BluetoothDeviceInfo>()) {
                    if (!settings.modules.bluetoothScan) emptyList()
                    else localModules.scanBluetoothLe(durationMs = 4_000L)
                }
            }

            val upnpDeferred = async {
                safeStep(emptyList<UpnpDeviceInfo>()) {
                    if (!settings.modules.upnpDiscovery) emptyList()
                    else localModules.discoverUpnpSsdp(timeoutMs = 2_000)
                }
            }

            val mdnsDeferred = async {
                safeStep(emptyList<MdnsServiceInfo>()) {
                    if (!settings.modules.mdnsDiscovery) emptyList()
                    else localModules.discoverMdnsServices(timeoutMs = 2_500L)
                }
            }

            val smbDeferred = async {
                safeStep(false) {
                    if (settings.modules.smbCheck && 445 in openPortNums) {
                        detectSmbV1(scanIp, settings.timeoutMs)
                    } else false
                }
            }

            val extDeferred = async {
                safeStep(emptyList()) {
                    if (!settings.modules.externalIntel || (settings.shodanApiKey.isBlank() && settings.censysApiKey.isBlank())) {
                        emptyList()
                    } else {
                        listOf(
                            async { safeStep(null) { intelClient.queryShodan(scanIp, settings.shodanApiKey) } },
                            async { safeStep(null) { intelClient.queryCensys(scanIp, settings.censysApiKey) } }
                        ).awaitAll().filterNotNull()
                    }
                }
            }

            val sslFindings = sslDeferred.await()
            val headerAudits = headersDeferred.await()
            val dnsResult = dnsDeferred.await()
            val wifi = wifiDeferred.await()
            val bleDevices = bleDeferred.await()
            val upnpDevices = upnpDeferred.await()
            val mdnsServices = mdnsDeferred.await()
            val smbV1Exposed = smbDeferred.await()
            val externalIntel = extDeferred.await()

            val routerAudit = if (settings.modules.routerAudit) {
                safeStep(null) { localModules.auditRouterGateway(wifi?.gatewayIp.orEmpty(), upnpDevices) }
            } else null

            val osGuess = if (settings.modules.osFingerprint) {
                inferOs(hosts.firstOrNull()?.ttl, enrichedPorts)
            } else "Unknown"

            val scoreResult = ThreatScoreCalculator.calculate(
                ports = enrichedPorts,
                sslFindings = sslFindings,
                httpHeadersAudits = headerAudits,
                wifi = wifi,
                smbV1Exposed = smbV1Exposed,
                routerAudit = routerAudit,
                bluetoothDevices = bleDevices,
                upnpDevices = upnpDevices,
                externalIntel = externalIntel
            )

            val secondaryHostPorts = if (settings.modules.portScanner && hosts.size > 1) {
                safeStep(emptyMap<String, Triple<List<Int>, String, Int>>()) {
                    val secondaryTargets = hosts.filter { it.ip != scanIp }.take(28)
                    onProgress(ScanProgressUpdate("Profiling ${secondaryTargets.size} discovered LAN devices...", 0.86f))
                    val topProbePorts = listOf(
                        21, 22, 23, 25, 53, 80, 139, 443, 445, 548, 554, 631,
                        1883, 3306, 3389, 5000, 5353, 5555, 5900, 7000, 8008, 8009,
                        8080, 8443, 9100, 62078
                    )
                    val probeSem = Semaphore(40)
                    secondaryTargets.map { host ->
                        async {
                            safeStep(host.ip to Triple(emptyList<Int>(), host.osGuess, host.riskScore)) {
                                val openOnHost = topProbePorts.map { p ->
                                    async {
                                        probeSem.withPermit {
                                            if (isPortQuickOpen(host.ip, p, minOf(settings.timeoutMs, 360))) p else null
                                        }
                                    }
                                }.awaitAll().filterNotNull().sorted()
                                val hostOs = inferOs(
                                    host.ttl,
                                    openOnHost.map { p ->
                                        PortResult(p, host.ip, PortState.OPEN, serviceMap[p] ?: guessCommonService(p))
                                    }
                                )
                                val hostRisk = (openOnHost.size * 12 +
                                    (if (445 in openOnHost || 23 in openOnHost) 35 else 0) +
                                    (if (3389 in openOnHost || 5900 in openOnHost) 20 else 0)
                                ).coerceIn(5, 95)
                                host.ip to Triple(openOnHost, hostOs, hostRisk)
                            }
                        }
                    }.awaitAll().toMap()
                }
            } else emptyMap()

            val initialHosts = hosts.map { h ->
                if (h.ip == scanIp) {
                    h.copy(
                        openPorts = openPortNums.sorted(),
                        osGuess = osGuess,
                        riskScore = scoreResult.score
                    )
                } else {
                    val extra = secondaryHostPorts[h.ip]
                    if (extra != null) {
                        h.copy(
                            openPorts = extra.first,
                            osGuess = extra.second,
                            riskScore = extra.third
                        )
                    } else h
                }
            }.ifEmpty {
                listOf(
                    DiscoveredHost(
                        ip = scanIp,
                        hostname = cleanTarget,
                        mac = arpMap[scanIp].orEmpty(),
                        reachableVia = "Direct",
                        openPorts = openPortNums.sorted(),
                        osGuess = osGuess,
                        riskScore = scoreResult.score
                    )
                )
            }

            val nowMs = System.currentTimeMillis()
            val connectedDevices = safeStep(emptyList<ConnectedDeviceDetail>()) {
                buildConnectedDeviceDetails(
                    nowMs = nowMs,
                    scanIp = scanIp,
                    arpMap = arpMap,
                    netbiosMap = netbiosMap,
                    hosts = initialHosts,
                    primaryPorts = enrichedPorts,
                    secondaryHostOpenPorts = secondaryHostPorts.mapValues { it.value.first },
                    serviceMap = serviceMap,
                    wifi = wifi,
                    routerAudit = routerAudit,
                    upnpDevices = upnpDevices,
                    mdnsServices = mdnsServices,
                    bleDevices = bleDevices
                )
            }

            // Propagate rich Apple/Android model names into discoveredHosts so Topology & Local Network also show exact names
            val deviceByIp = connectedDevices.associateBy { it.ip }
            val updatedHosts = initialHosts.map { h ->
                val rich = deviceByIp[h.ip]
                if (rich != null) {
                    h.copy(
                        hostname = rich.deviceName,
                        osGuess = rich.osGuess.ifBlank { h.osGuess },
                        mac = rich.mac.ifBlank { h.mac },
                        riskScore = maxOf(h.riskScore, rich.riskScore)
                    )
                } else h
            }

            val duration = System.currentTimeMillis() - startedAt
            val cveCount = enrichedPorts.flatMap { it.cveMatches }.distinctBy { it.cveId }.size
            val summary = "${openPortNums.size} open port(s), $cveCount CVE(s), ${connectedDevices.size} LAN device(s), OS: $osGuess"

            onProgress(ScanProgressUpdate("Scan complete!", 1.0f))

            ScanReport(
                localId = UUID.randomUUID().toString(),
                target = cleanTarget,
                resolvedTargetIp = scanIp,
                profile = profile,
                timestampMillis = nowMs,
                durationMillis = duration,
                threatScore = scoreResult.score,
                riskLevel = scoreResult.riskLevel,
                summary = summary,
                osGuess = osGuess,
                smbV1Exposed = smbV1Exposed,
                discoveredHosts = updatedHosts,
                ports = enrichedPorts,
                sslFindings = sslFindings,
                httpHeadersAudits = headerAudits,
                dnsResult = dnsResult,
                wifiFingerprint = wifi,
                bluetoothDevices = bleDevices,
                upnpDevices = upnpDevices,
                mdnsServices = mdnsServices,
                routerAudit = routerAudit,
                externalIntel = externalIntel,
                threatBreakdown = scoreResult.breakdown,
                connectedDevices = connectedDevices,
                rootPrivilegedUsed = rootArpUsed
            )
        }
    }

    private fun expandTargetHosts(
        target: String,
        hostDiscoveryEnabled: Boolean,
        maxSubnetHosts: Int
    ): List<String> {
        if (target.contains("/") && hostDiscoveryEnabled) {
            val parts = target.split("/")
            val baseIp = parts.getOrNull(0) ?: return listOf(target)
            val prefix = parts.getOrNull(1)?.toIntOrNull() ?: 24
            val octets = baseIp.split(".").mapNotNull { it.toIntOrNull() }
            if (octets.size == 4 && prefix in 24..32) {
                val baseInt = (octets[0] shl 24) or (octets[1] shl 16) or (octets[2] shl 8) or octets[3]
                val hostBits = 32 - prefix
                val count = (1 shl hostBits).coerceAtMost(256)
                val networkInt = baseInt and (-1 shl hostBits)
                return if (count <= 2) listOf(baseIp) else {
                    (1 until (count - 1)).take(maxSubnetHosts.coerceIn(8, 254)).map { offset ->
                        val addr = networkInt + offset
                        "${(addr ushr 24) and 0xFF}.${(addr ushr 16) and 0xFF}.${(addr ushr 8) and 0xFF}.${addr and 0xFF}"
                    }
                }
            }
        }
        val resolved = runCatching { InetAddress.getByName(target).hostAddress }.getOrNull()
        return listOf(resolved ?: target)
    }

    private suspend fun discoverLiveHosts(
        ips: List<String>,
        arpMap: Map<String, String>,
        timeoutMs: Int,
        useRootMode: Boolean,
        onProgress: suspend (ScanProgressUpdate) -> Unit
    ): Pair<List<DiscoveredHost>, Map<String, String>> = coroutineScope {
        val netbiosResults = java.util.concurrent.ConcurrentHashMap<String, String>()
        if (ips.size <= 1) {
            val ip = ips.firstOrNull() ?: return@coroutineScope (emptyList<DiscoveredHost>() to emptyMap())
            val start = System.currentTimeMillis()
            val (rootReachable, rootTtl) = if (useRootMode) RootAccessManager.pingHostAsRoot(ip) else (false to null)
            val sysTelemetry = if (!rootReachable) systemPingWithTelemetry(ip, 1) else null
            val icmpOk = rootReachable || sysTelemetry?.reachable == true ||
                runCatching { InetAddress.getByName(ip).isReachable(timeoutMs) }.getOrDefault(false)
            val nbName = DeviceClassifier.queryNetbiosName(ip, 220)?.also { netbiosResults[ip] = it }
            val rtt = sysTelemetry?.rttMs ?: (System.currentTimeMillis() - start).coerceAtLeast(1L)
            val host = DiscoveredHost(
                ip = ip,
                hostname = nbName ?: runCatching { InetAddress.getByName(ip).canonicalHostName }.getOrDefault(ip),
                mac = arpMap[ip].orEmpty(),
                reachableVia = if (rootReachable) "Root ICMP" else if (icmpOk) "ICMP/Echo" else "Target",
                ttl = rootTtl ?: sysTelemetry?.ttl,
                rttMs = if (icmpOk) rtt else 0L
            )
            onProgress(ScanProgressUpdate("Target resolved: $ip", 0.14f, discoveredHost = host))
            return@coroutineScope (listOf(host) to netbiosResults.toMap())
        }

        val sem = Semaphore(24)
        val tcpProbeSem = Semaphore(48)
        // Includes iOS Lockdownd (62078), Android ADB (5555), AirPlay (7000), Cast (8008/8009), mDNS (5353), Printer (9100)
        val probePorts = listOf(80, 443, 62078, 5555, 445, 7000, 8008, 8080, 22, 9100)
        val probeTimeout = timeoutMs.coerceIn(160, 280)
        val scannedCount = AtomicInteger(0)
        val totalCount = ips.size.coerceAtLeast(1)

        val liveHosts = ips.map { ip ->
            async {
                sem.withPermit {
                    safeStep<DiscoveredHost?>(null) {
                        val start = System.currentTimeMillis()
                        // 1) Fast NetBIOS UDP probe (simultaneously warms kernel ARP cache & resolves Windows/Mac/NAS name)
                        val nbDeferred = async { DeviceClassifier.queryNetbiosName(ip, 180) }
                        // 2) System ICMP ping / root ICMP
                        val pingDeferred = async {
                            if (useRootMode) {
                                val (ok, ttl) = RootAccessManager.pingHostAsRoot(ip)
                                PingTelemetry(ok, ttl, null)
                            } else {
                                val sys = systemPingWithTelemetry(ip, 1)
                                if (sys.reachable) {
                                    sys
                                } else {
                                    val fallbackOk = runCatching { InetAddress.getByName(ip).isReachable(200) }.getOrDefault(false)
                                    PingTelemetry(fallbackOk, null, null)
                                }
                            }
                        }

                        val nbName = nbDeferred.await()
                        if (!nbName.isNullOrBlank()) netbiosResults[ip] = nbName
                        val pingRes = pingDeferred.await()
                        val icmpOk = pingRes.reachable

                        // 3) Bounded TCP probe: BOTH open port AND TCP RST (ConnectException) prove host is alive without exhausting FDs!
                        var tcpOpenPort: Int? = null
                        var tcpRstPort: Int? = null
                        if (!icmpOk && nbName == null) {
                            val probes = coroutineScope {
                                probePorts.map { port ->
                                    async {
                                        tcpProbeSem.withPermit {
                                            port to probeTcpReachability(ip, port, probeTimeout)
                                        }
                                    }
                                }.awaitAll()
                            }
                            tcpOpenPort = probes.firstOrNull { it.second == 1 }?.first
                            tcpRstPort = probes.firstOrNull { it.second == 2 }?.first
                        }

                        val hasArp = !arpMap[ip].isNullOrBlank()
                        val done = scannedCount.incrementAndGet()
                        val alive = icmpOk || nbName != null || tcpOpenPort != null || tcpRstPort != null || hasArp
                        if (alive) {
                            val via = when {
                                useRootMode && icmpOk -> "Root ICMP"
                                icmpOk -> "ICMP"
                                nbName != null -> "NetBIOS/UDP"
                                tcpOpenPort != null -> "TCP/$tcpOpenPort"
                                tcpRstPort != null -> "TCP RST/$tcpRstPort"
                                else -> "ARP"
                            }
                            val measuredRtt = when {
                                pingRes.rttMs != null -> pingRes.rttMs
                                icmpOk || nbName != null || tcpOpenPort != null || tcpRstPort != null ->
                                    (System.currentTimeMillis() - start).coerceAtLeast(1L)
                                else -> 0L
                            }
                            val hostObj = DiscoveredHost(
                                ip = ip,
                                hostname = nbName ?: runCatching { InetAddress.getByName(ip).canonicalHostName }.getOrDefault(ip),
                                mac = arpMap[ip].orEmpty(),
                                reachableVia = via,
                                ttl = pingRes.ttl,
                                rttMs = measuredRtt
                            )
                            onProgress(
                                ScanProgressUpdate(
                                    phaseLabel = "LAN sweep ($done/$totalCount): found $ip",
                                    progress = 0.06f + (done.toFloat() / totalCount) * 0.10f,
                                    discoveredHost = hostObj
                                )
                            )
                            hostObj
                        } else {
                            if (done % 40 == 0) {
                                onProgress(
                                    ScanProgressUpdate(
                                        phaseLabel = "Sweeping subnet ($done/$totalCount)...",
                                        progress = 0.06f + (done.toFloat() / totalCount) * 0.10f
                                    )
                                )
                            }
                            null
                        }
                    }
                }
            }
        }.awaitAll().filterNotNull()

        liveHosts to netbiosResults.toMap()
    }

    /**
     * Returns:
     *  1 = TCP port OPEN (SYN-ACK)
     *  2 = TCP RST (Connection refused -> host IP is ALIVE, firewall/stack active!)
     *  0 = Timeout / NoRouteToHost (no response)
     */
    private fun probeTcpReachability(ip: String, port: Int, timeoutMs: Int): Int {
        return try {
            Socket().use { it.connect(InetSocketAddress(ip, port), timeoutMs) }
            1
        } catch (_: ConnectException) {
            2
        } catch (_: Exception) {
            0
        }
    }

    private data class PingTelemetry(
        val reachable: Boolean,
        val ttl: Int?,
        val rttMs: Long?
    )

    private fun systemPingWithTelemetry(ip: String, timeoutSec: Int = 1): PingTelemetry = runCatching {
        var proc: Process? = null
        try {
            proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", timeoutSec.toString(), ip)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().use { it.readText() }
            val finished = proc.waitFor(timeoutSec * 1000L + 350L, TimeUnit.MILLISECONDS)
            val reachable = (finished && proc.exitValue() == 0) ||
                out.contains("1 received", ignoreCase = true) ||
                out.contains("bytes from", ignoreCase = true)
            val parsedTtl = Regex("""ttl=(\d+)""", RegexOption.IGNORE_CASE)
                .find(out)?.groupValues?.getOrNull(1)?.toIntOrNull()
            val parsedRtt = Regex("""time=([0-9.]+)\s*ms""", RegexOption.IGNORE_CASE)
                .find(out)?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1L)
            PingTelemetry(reachable, parsedTtl, parsedRtt)
        } finally {
            runCatching { proc?.destroyForcibly() }
        }
    }.getOrDefault(PingTelemetry(false, null, null))

    private fun isPrivateIpv4(ip: String): Boolean {
        val octets = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (octets.size != 4) return false
        return octets[0] == 10 ||
            (octets[0] == 172 && octets[1] in 16..31) ||
            (octets[0] == 192 && octets[1] == 168)
    }

    private fun isSameSubnet24(ipA: String, ipB: String): Boolean {
        val a = ipA.substringBeforeLast(".", "")
        val b = ipB.substringBeforeLast(".", "")
        return a.isNotBlank() && a == b
    }

    private fun isPortQuickOpen(ip: String, port: Int, timeoutMs: Int): Boolean = runCatching {
        Socket().use { it.connect(InetSocketAddress(ip, port), timeoutMs); true }
    }.getOrDefault(false)

    private suspend fun scanTcpPorts(
        ip: String,
        ports: List<Int>,
        timeoutMs: Int,
        concurrency: Int,
        retryCount: Int,
        serviceMap: Map<Int, String>,
        grabBanners: Boolean,
        onProgress: suspend (ScanProgressUpdate) -> Unit
    ): List<PortResult> = coroutineScope {
        val sem = Semaphore(concurrency.coerceIn(10, 64))
        val total = ports.size.coerceAtLeast(1)
        val completed = AtomicInteger(0)

        ports.map { port ->
            async {
                sem.withPermit {
                    val startNs = System.nanoTime()
                    var state = PortState.CLOSED
                    val maxAttempts = 1 + retryCount.coerceIn(0, 2)
                    for (attempt in 0 until maxAttempts) {
                        try {
                            Socket().use { socket ->
                                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                                state = PortState.OPEN
                            }
                            break
                        } catch (_: SocketTimeoutException) {
                            state = PortState.FILTERED
                        } catch (_: ConnectException) {
                            state = PortState.CLOSED
                            break
                        } catch (_: Exception) {
                            state = PortState.FILTERED
                        }
                    }
                    val rttMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
                    val service = serviceMap[port] ?: guessCommonService(port)
                    val banner = if (state == PortState.OPEN && grabBanners) {
                        grabServiceBanner(ip, port, timeoutMs)
                    } else ""

                    val result = PortResult(
                        port = port,
                        hostIp = ip,
                        state = state,
                        service = service,
                        banner = banner,
                        responseTimeMs = rttMs
                    )
                    val done = completed.incrementAndGet()
                    if (state == PortState.OPEN || done % 25 == 0) {
                        val frac = 0.18f + (done.toFloat() / total) * 0.36f
                        onProgress(
                            ScanProgressUpdate(
                                phaseLabel = "Port scan: $done/$total",
                                progress = frac,
                                discoveredPort = if (state == PortState.OPEN) result else null
                            )
                        )
                    }
                    result
                }
            }
        }.awaitAll().sortedWith(compareBy<PortResult> { it.state != PortState.OPEN }.thenBy { it.port })
    }

    private fun grabServiceBanner(ip: String, port: Int, timeoutMs: Int): String = runCatching {
        if (port == 443 || port == 8443) {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, trustAll, null) }
            (ctx.socketFactory.createSocket() as SSLSocket).use { tlsSock ->
                tlsSock.connect(InetSocketAddress(ip, port), timeoutMs)
                tlsSock.soTimeout = minOf(timeoutMs + 500, 1800)
                tlsSock.startHandshake()
                val out = tlsSock.getOutputStream()
                out.write("HEAD / HTTP/1.1\r\nHost: $ip\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                val reader = BufferedReader(InputStreamReader(tlsSock.getInputStream()))
                val lines = (1..8).mapNotNull { reader.readLine() }
                val server = lines.firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                return@runCatching server ?: lines.firstOrNull().orEmpty()
            }
        }

        Socket().use { sock ->
            sock.connect(InetSocketAddress(ip, port), timeoutMs)
            sock.soTimeout = minOf(timeoutMs + 400, 1500)
            val out = sock.getOutputStream()
            val input = sock.getInputStream()

            when (port) {
                80, 8080, 8000, 8008 -> {
                    out.write("HEAD / HTTP/1.1\r\nHost: $ip\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val reader = BufferedReader(InputStreamReader(input))
                    val lines = (1..8).mapNotNull { reader.readLine() }
                    val server = lines.firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                    server ?: lines.firstOrNull().orEmpty()
                }
                554 -> {
                    out.write("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n".toByteArray())
                    out.flush()
                    val reader = BufferedReader(InputStreamReader(input))
                    (1..4).mapNotNull { reader.readLine() }.joinToString(" | ").take(160)
                }
                21, 22 -> {
                    val reader = BufferedReader(InputStreamReader(input))
                    reader.readLine().orEmpty().trim().take(160)
                }
                25, 587 -> {
                    val reader = BufferedReader(InputStreamReader(input))
                    val welcome = reader.readLine().orEmpty()
                    out.write("EHLO netguard.local\r\n".toByteArray())
                    out.flush()
                    val ehlo = reader.readLine().orEmpty()
                    "$welcome $ehlo".trim()
                }
                6379 -> {
                    out.write("INFO server\r\n".toByteArray())
                    out.flush()
                    val reader = BufferedReader(InputStreamReader(input))
                    (1..5).mapNotNull { reader.readLine() }.joinToString(" | ").take(160)
                }
                3306 -> {
                    val buf = ByteArray(128)
                    val read = input.read(buf)
                    if (read > 5) {
                        val version = buf.copyOfRange(5, read).takeWhile { it != 0.toByte() }.toByteArray()
                        "MySQL ${String(version, Charsets.UTF_8)}"
                    } else ""
                }
                else -> {
                    val buf = ByteArray(256)
                    val read = input.read(buf)
                    if (read > 0) String(buf, 0, read, Charsets.UTF_8).replace(Regex("[\\r\\n]+"), " ").trim().take(160)
                    else ""
                }
            }
        }
    }.getOrDefault("")

    private fun detectSmbV1(ip: String, timeoutMs: Int): Boolean = runCatching {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(ip, 445), timeoutMs)
            sock.soTimeout = timeoutMs
            // Standard read-only SMBv1 Negotiate Protocol Request (NT LM 0.12 dialect)
            val smbNegotiate = byteArrayOf(
                0x00, 0x00, 0x00, 0x2f, // NetBIOS session header (47 bytes)
                0xff.toByte(), 0x53, 0x4d, 0x42, // SMB1 magic: 0xFF 'S' 'M' 'B'
                0x72, // Command: Negotiate Protocol
                0x00, 0x00, 0x00, 0x00, // Status
                0x18, 0x53, 0xc8.toByte(), // Flags + Flags2
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0xff.toByte(), 0xfe.toByte(), 0x00, 0x00, 0x00, 0x00,
                0x00, // WordCount = 0
                0x0c, 0x00, // ByteCount = 12
                0x02, // Dialect format
                0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20, 0x30, 0x2e, 0x31, 0x32, 0x00 // "NT LM 0.12\0"
            )
            sock.getOutputStream().write(smbNegotiate)
            sock.getOutputStream().flush()
            val resp = ByteArray(64)
            val len = sock.getInputStream().read(resp)
            len >= 9 && resp[4] == 0xff.toByte() && resp[5] == 0x53.toByte() &&
                resp[6] == 0x4d.toByte() && resp[7] == 0x42.toByte() && resp[8] == 0x72.toByte()
        }
    }.getOrDefault(false)

    private suspend fun inspectSslTls(host: String, ip: String, port: Int): SslInfo? {
        val ctSummary = intelClient.queryCertificateTransparency(host)
        return runCatching {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val sslCtx = SSLContext.getInstance("TLS").apply { init(null, trustAll, null) }
            val socket = (sslCtx.socketFactory.createSocket() as SSLSocket).apply {
                connect(InetSocketAddress(ip, port), 2500)
                soTimeout = 2500
                startHandshake()
            }
            val session = socket.session
            val certs = session.peerCertificates.filterIsInstance<X509Certificate>()
            val leaf = certs.firstOrNull()
            val negotiatedCipher = session.cipherSuite.orEmpty()
            val enabledProtocols = socket.enabledProtocols?.toList().orEmpty()
            val supportedCiphers = socket.supportedCipherSuites?.take(20).orEmpty()
            socket.close()

            // Probe TLS version support explicitly
            val testedProtocols = listOf("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
            val activeProtocols = testedProtocols.filter { proto ->
                runCatching {
                    (sslCtx.socketFactory.createSocket() as SSLSocket).use { probe ->
                        if (proto in probe.supportedProtocols) {
                            probe.enabledProtocols = arrayOf(proto)
                            probe.connect(InetSocketAddress(ip, port), 1500)
                            probe.soTimeout = 1500
                            probe.startHandshake()
                            true
                        } else false
                    }
                }.getOrDefault(false)
            }

            val weakProtos = activeProtocols.filter { it == "TLSv1" || it == "TLSv1.1" }
            val weakCiphers = (listOf(negotiatedCipher) + supportedCiphers).distinct().filter { c ->
                c.contains("RC4", true) || c.contains("3DES", true) ||
                    c.contains("NULL", true) || c.contains("EXPORT", true) || c.contains("_DES_", true)
            }

            val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
            val now = Date()
            val notAfter = leaf?.notAfter ?: now
            val daysRem = TimeUnit.MILLISECONDS.toDays(notAfter.time - now.time)
            val subject = leaf?.subjectX500Principal?.name ?: "Unknown"
            val issuer = leaf?.issuerX500Principal?.name ?: "Unknown"
            val sans = runCatching {
                leaf?.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
            }.getOrDefault(emptyList())

            val hostnameMatched = runCatching {
                HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)
            }.getOrDefault(false)

            SslInfo(
                port = port,
                host = host,
                subject = subject,
                issuer = issuer,
                sanList = sans,
                validFrom = leaf?.notBefore?.let { sdf.format(it) } ?: "N/A",
                validUntil = sdf.format(notAfter),
                daysRemaining = daysRem,
                serialNumber = leaf?.serialNumber?.toString(16)?.uppercase() ?: "N/A",
                signatureAlgorithm = leaf?.sigAlgName ?: "N/A",
                supportedProtocols = activeProtocols.ifEmpty { enabledProtocols },
                weakProtocols = weakProtos,
                cipherSuites = listOf(negotiatedCipher),
                weakCiphers = weakCiphers,
                selfSigned = subject == issuer,
                expired = daysRem < 0,
                hostnameMatch = hostnameMatched,
                ctLogEntriesCount = ctSummary.entriesCount,
                ctIssuers = ctSummary.issuers
            )
        }.getOrNull()
    }

    private fun inspectHttpHeaders(
        host: String,
        ip: String,
        port: Int,
        userAgent: String
    ): HttpHeadersAudit? {
        val isHttps = port == 443 || port == 8443
        val scheme = if (isHttps) "https" else "http"
        val url = "$scheme://$host:$port/"

        return runCatching {
            val rawHeaders = mutableMapOf<String, String>()
            var statusCode = 0

            val sock: Socket = if (isHttps) {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS").apply { init(null, trustAll, null) }
                (ctx.socketFactory.createSocket() as SSLSocket).apply {
                    connect(InetSocketAddress(ip, port), 2500)
                    soTimeout = 2500
                    startHandshake()
                }
            } else {
                Socket().apply {
                    connect(InetSocketAddress(ip, port), 2500)
                    soTimeout = 2500
                }
            }

            sock.use { s ->
                val out = s.getOutputStream()
                val safeUa = userAgent.ifBlank { "NetGuardPro/1.0" }.replace(Regex("[\\r\\n]"), "")
                out.write("GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\nUser-Agent: $safeUa\r\n\r\n".toByteArray())
                out.flush()
                val reader = BufferedReader(InputStreamReader(s.getInputStream()))
                val statusLine = reader.readLine() ?: return null
                statusCode = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 200
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isBlank()) break
                    val idx = line.indexOf(':')
                    if (idx > 0) {
                        rawHeaders[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
                    }
                }
            }

            val checks = evaluateSecurityHeaders(rawHeaders)
            val passCount = checks.count { it.status == HeaderStatus.PASS }
            val warnCount = checks.count { it.status == HeaderStatus.WARN }
            val score = ((passCount * 100 + warnCount * 50) / checks.size).coerceIn(0, 100)

            HttpHeadersAudit(
                url = url,
                statusCode = statusCode,
                serverBanner = rawHeaders["server"] ?: "Undisclosed",
                score = score,
                checks = checks
            )
        }.getOrNull()
    }

    private fun evaluateSecurityHeaders(headers: Map<String, String>): List<HttpHeaderCheck> {
        fun check(name: String, rec: String, evaluator: (String?) -> HeaderStatus): HttpHeaderCheck {
            val v = headers[name.lowercase()]
            return HttpHeaderCheck(name, v, evaluator(v), rec)
        }
        return listOf(
            check("Strict-Transport-Security", "Set max-age>=31536000; includeSubDomains") { v ->
                when {
                    v == null -> HeaderStatus.FAIL
                    v.contains("max-age=0") -> HeaderStatus.WARN
                    else -> HeaderStatus.PASS
                }
            },
            check("Content-Security-Policy", "Restrict script-src & default-src; avoid unsafe-inline") { v ->
                when {
                    v == null -> HeaderStatus.FAIL
                    v.contains("unsafe-inline") || v.contains("*") -> HeaderStatus.WARN
                    else -> HeaderStatus.PASS
                }
            },
            check("X-Frame-Options", "Set DENY or SAMEORIGIN to prevent clickjacking") { v ->
                when {
                    v == null -> HeaderStatus.FAIL
                    v.equals("DENY", true) || v.equals("SAMEORIGIN", true) -> HeaderStatus.PASS
                    else -> HeaderStatus.WARN
                }
            },
            check("X-Content-Type-Options", "Set nosniff") { v ->
                if (v?.equals("nosniff", true) == true) HeaderStatus.PASS else HeaderStatus.FAIL
            },
            check("X-XSS-Protection", "Set 1; mode=block or rely on strict CSP") { v ->
                when {
                    v == null -> HeaderStatus.FAIL
                    v.contains("1") -> HeaderStatus.PASS
                    else -> HeaderStatus.WARN
                }
            },
            check("Referrer-Policy", "Set strict-origin-when-cross-origin or no-referrer") { v ->
                if (v != null) HeaderStatus.PASS else HeaderStatus.FAIL
            },
            check("Permissions-Policy", "Explicitly disable unused browser APIs (camera, mic, geo)") { v ->
                if (v != null) HeaderStatus.PASS else HeaderStatus.FAIL
            },
            check("Cross-Origin-Resource-Policy", "Set same-origin or same-site") { v ->
                if (v != null) HeaderStatus.PASS else HeaderStatus.FAIL
            }
        )
    }

    private suspend fun correlateCves(ports: List<PortResult>): List<PortResult> {
        val allCves = cveDao.getAllOnce()
        return ports.map { pr ->
            if (pr.state != PortState.OPEN) return@map pr
            val matched = allCves.filter { c ->
                c.port == pr.port ||
                    c.service.equals(pr.service, ignoreCase = true) ||
                    (pr.banner.isNotBlank() && c.service.length >= 3 && pr.banner.contains(c.service, ignoreCase = true))
            }.take(5).map { c ->
                CveMatch(
                    cveId = c.cveId,
                    cvss = c.cvss,
                    service = c.service,
                    port = c.port,
                    description = c.description,
                    affected = c.affected,
                    patchUrl = c.patchUrl
                )
            }
            pr.copy(cveMatches = matched)
        }
    }

    private fun resolvePortList(profile: ScanProfile, settings: ScannerSettings): List<Int> {
        val top20 = listOf(21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443)
        val top100 = (top20 + listOf(
            20, 69, 111, 123, 161, 179, 389, 465, 500, 514, 515, 548, 554, 587, 631, 636,
            873, 1080, 1194, 1433, 1521, 1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376,
            3000, 3690, 4369, 4443, 5000, 5060, 5353, 5432, 5555, 5672, 5984, 6379, 6443,
            6667, 7001, 7474, 8000, 8008, 8009, 8081, 8883, 8888, 9000, 9090, 9092, 9100,
            9200, 9418, 10000, 11211, 27017, 50070
        )).distinct()

        return when (profile) {
            ScanProfile.QUICK -> top20
            ScanProfile.STANDARD -> top100
            ScanProfile.FULL, ScanProfile.FULL_AUDIT -> (top100 + (1..1024)).distinct().take(1000)
            ScanProfile.AGGRESSIVE -> {
                val start = settings.portRangeStart.coerceIn(1, 65535)
                val end = settings.portRangeEnd.coerceIn(start, 65535)
                if (end - start <= 10_000) (start..end).toList() else (top100 + (1..4096)).distinct()
            }
            ScanProfile.CUSTOM -> settings.customPorts.ifEmpty { top20 }
            ScanProfile.WEB_SERVER -> listOf(80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090)
            ScanProfile.IOT_DEVICE -> listOf(22, 23, 80, 443, 554, 1883, 1900, 5000, 5353, 5555, 8080, 8883)
            ScanProfile.PRINTER -> listOf(21, 23, 80, 161, 443, 515, 631, 9100, 5353, 1900)
            ScanProfile.ROUTER -> listOf(21, 22, 23, 53, 80, 161, 443, 500, 1723, 1900, 5000, 8080, 8443)
        }
    }

    private suspend fun buildConnectedDeviceDetails(
        nowMs: Long,
        scanIp: String,
        arpMap: Map<String, String>,
        netbiosMap: Map<String, String>,
        hosts: List<DiscoveredHost>,
        primaryPorts: List<PortResult>,
        secondaryHostOpenPorts: Map<String, List<Int>>,
        serviceMap: Map<Int, String>,
        wifi: WifiFingerprint?,
        routerAudit: RouterAuditInfo?,
        upnpDevices: List<UpnpDeviceInfo>,
        mdnsServices: List<MdnsServiceInfo>,
        bleDevices: List<BluetoothDeviceInfo>
    ): List<ConnectedDeviceDetail> = coroutineScope {
        val gatewayIp = wifi?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }.orEmpty()
        val localIp = wifi?.localIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }.orEmpty()
        val routerDistMeters = wifi?.estimatedDistanceMeters?.takeIf { it > 0.0 } ?: 0.0

        val candidateIps = linkedSetOf<String>()
        if (gatewayIp.isNotBlank()) candidateIps += gatewayIp
        if (localIp.isNotBlank()) candidateIps += localIp
        hosts.forEach { if (it.ip.isNotBlank()) candidateIps += it.ip }
        arpMap.entries.forEach { (ip, mac) ->
            if (ip.isNotBlank() && mac.isNotBlank() && (isSameSubnet24(ip, gatewayIp.ifBlank { scanIp }))) {
                candidateIps += ip
            }
        }
        upnpDevices.forEach { if (it.ip.isNotBlank()) candidateIps += it.ip }
        mdnsServices.forEach { if (it.hostIp.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) candidateIps += it.hostIp }

        // Enrich any candidates missing from netbiosMap with fast parallel NetBIOS NBSTAT queries
        val missingNb = candidateIps.filter { it !in netbiosMap && it != localIp }
        val extraNetbios = missingNb.map { ip ->
            async { ip to DeviceClassifier.queryNetbiosName(ip, 180) }
        }.awaitAll().mapNotNull { (ip, name) -> name?.let { ip to it } }.toMap()
        val combinedNetbios = netbiosMap + extraNetbios

        val hostMap = hosts.associateBy { it.ip }
        val upnpByIp = upnpDevices.groupBy { it.ip }
        val mdnsByIp = mdnsServices.groupBy { it.hostIp }

        val presenceKeys = candidateIps.associateWith { ip ->
            val mac = when {
                ip == gatewayIp && !wifi?.bssid.isNullOrBlank() && wifi?.bssid?.contains(":") == true -> wifi.bssid
                else -> hostMap[ip]?.mac?.ifBlank { null } ?: arpMap[ip].orEmpty()
            }
            mac.ifBlank { ip }
        }

        val firstSeenLookup = NetworkTelemetryHelper.updateAndGetFirstSeenMap(
            appContext,
            presenceKeys.values.map { it to nowMs }
        )

        // Batch-resolve all discovered MAC OUIs via local Room IEEE database + live API fallback & caching
        val allDiscoveredMacs = buildSet {
            wifi?.bssid?.takeIf { it.contains(":") }?.let { add(it) }
            presenceKeys.values.filter { it.contains(":") }.forEach { add(it) }
            bleDevices.mapNotNull { it.address.takeIf { addr -> addr.contains(":") } }.forEach { add(it) }
        }
        val resolvedOuiMap = ouiRepository.batchResolveVendors(allDiscoveredMacs, allowOnlineFallback = true)

        candidateIps.map { ip ->
            val isRouter = ip == gatewayIp && gatewayIp.isNotBlank()
            val isThisDevice = ip == localIp && localIp.isNotBlank()
            val host = hostMap[ip]
            val upnpList = upnpByIp[ip].orEmpty()
            val mdnsList = mdnsByIp[ip].orEmpty()

            val mac = when {
                isRouter && !wifi?.bssid.isNullOrBlank() && wifi?.bssid?.contains(":") == true -> wifi.bssid
                else -> host?.mac?.ifBlank { null } ?: arpMap[ip].orEmpty()
            }

            val hostPorts: List<PortResult> = when {
                ip == scanIp -> primaryPorts.filter { it.state == PortState.OPEN }
                secondaryHostOpenPorts[ip] != null -> secondaryHostOpenPorts[ip]!!.map { p ->
                    PortResult(
                        port = p,
                        hostIp = ip,
                        state = PortState.OPEN,
                        service = serviceMap[p] ?: guessCommonService(p)
                    )
                }
                else -> upnpList.flatMap { it.advertisedPorts }.distinct().map { p ->
                    PortResult(
                        port = p,
                        hostIp = ip,
                        state = PortState.OPEN,
                        service = serviceMap[p] ?: guessCommonService(p)
                    )
                }
            }

            val ouiVendor = resolvedOuiMap[mac.trim().uppercase(Locale.US)]?.vendor
            val identity = DeviceClassifier.resolveRichDeviceIdentity(
                ip = ip,
                mac = mac,
                isRouter = isRouter,
                isThisDevice = isThisDevice,
                wifi = wifi,
                routerAudit = routerAudit,
                upnpList = upnpList,
                mdnsList = mdnsList,
                netbiosName = combinedNetbios[ip],
                rdnsHostname = host?.hostname,
                hostPorts = hostPorts,
                hostOsHint = host?.osGuess,
                bleDevices = bleDevices,
                resolvedVendorOverride = ouiVendor
            )

            val bleMatch = bleDevices.firstOrNull { b ->
                b.name.isNotBlank() && b.name != "Unknown BLE" &&
                    (identity.displayName.contains(b.name, ignoreCase = true) || b.name.contains(identity.vendor, ignoreCase = true))
            }
            val rtt = host?.rttMs ?: 0L
            val (distMeters, distSrc) = NetworkTelemetryHelper.estimateLanPeerDistanceMeters(
                baseRouterMeters = routerDistMeters,
                rttMs = rtt,
                bleRssi = bleMatch?.rssi?.takeIf { it < 0 },
                isThisDevice = isThisDevice,
                isRouter = isRouter
            )

            val localRate = (wifi?.localRxBytesPerSec ?: 0L) + (wifi?.localTxBytesPerSec ?: 0L)
            val (eatLevel, eatScore, activityNote) = NetworkTelemetryHelper.assessConnectionLoad(
                openPorts = hostPorts,
                rttMs = rtt,
                hasUpnp = upnpList.isNotEmpty(),
                mdnsTypes = mdnsList.map { it.serviceType },
                isRouter = isRouter,
                isThisDevice = isThisDevice,
                localTotalBytesPerSec = localRate
            )

            val threats = NetworkTelemetryHelper.assessDeviceThreats(
                ports = hostPorts,
                isRouter = isRouter,
                routerAudit = routerAudit,
                wifi = wifi,
                isThisDevice = isThisDevice
            )
            val riskScore = NetworkTelemetryHelper.calculateDeviceRiskScore(hostPorts, threats, isRouter)
            val pKey = presenceKeys[ip] ?: ip
            val firstSeen = firstSeenLookup[pKey] ?: nowMs

            ConnectedDeviceDetail(
                ip = ip,
                mac = mac,
                deviceName = identity.displayName,
                vendor = identity.vendor,
                deviceType = identity.deviceType,
                osGuess = identity.osGuess,
                reachableVia = when {
                    isThisDevice -> "Local Interface"
                    host != null -> host.reachableVia
                    upnpList.isNotEmpty() -> "UPnP/SSDP"
                    mdnsList.isNotEmpty() -> "mDNS"
                    else -> "ARP Neighbor"
                },
                firstSeenMillis = firstSeen,
                lastSeenMillis = nowMs,
                rttMs = rtt,
                estimatedDistanceMeters = distMeters,
                distanceSource = distSrc,
                connectionEatLevel = eatLevel,
                connectionEatScore = eatScore,
                estimatedActivityNote = activityNote,
                openPorts = hostPorts,
                potentialThreats = threats,
                riskScore = riskScore,
                isRouter = isRouter,
                isThisDevice = isThisDevice,
                modelGuess = identity.modelGuess,
                isRandomizedMac = identity.isRandomizedMac
            )
        }.sortedWith(
            compareByDescending<ConnectedDeviceDetail> { it.isRouter }
                .thenByDescending { it.isThisDevice }
                .thenByDescending { it.riskScore }
                .thenByDescending { it.connectionEatScore }
        )
    }

    private fun readArpCacheBestEffort(useRootMode: Boolean): Pair<Map<String, String>, Boolean> {
        val map = mutableMapOf<String, String>()
        var rootUsed = false

        if (useRootMode) {
            val rootArp = RootAccessManager.readKernelArpAndNeighbors()
            if (rootArp.isNotEmpty()) {
                map.putAll(rootArp)
                rootUsed = true
            }
        }

        // 1. Classic /proc/net/arp (works on Android <= 9 and some devices)
        runCatching {
            val file = File("/proc/net/arp")
            if (file.canRead()) {
                file.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 4 && cols[3] != "00:00:00:00:00:00") {
                        map.putIfAbsent(cols[0], cols[3].uppercase())
                    }
                }
            }
        }
        // 2. Netlink fallback via `ip neigh show` (works on Android 10-15 where /proc/net/arp is SELinux blocked)
        runCatching {
            var proc: Process? = null
            try {
                proc = ProcessBuilder("ip", "neigh", "show")
                    .redirectErrorStream(true)
                    .start()
                val macRegex = Regex("lladdr\\s+([0-9a-fA-F:]{17})")
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        val upper = line.uppercase(Locale.US)
                        if ("FAILED" in upper || "INCOMPLETE" in upper) return@forEach
                        val ip = line.substringBefore(" ").trim()
                        if (ip.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
                            val mac = macRegex.find(line)?.groupValues?.getOrNull(1)?.uppercase(Locale.US)
                            if (!mac.isNullOrBlank() && mac != "00:00:00:00:00:00") {
                                map.putIfAbsent(ip, mac)
                            }
                        }
                    }
                }
                proc.waitFor(800, TimeUnit.MILLISECONDS)
            } finally {
                runCatching { proc?.destroyForcibly() }
            }
        }
        return map to rootUsed
    }

    private fun inferOs(ttl: Int?, ports: List<PortResult>): String {
        val open = ports.filter { it.state == PortState.OPEN }
        val openNums = open.map { it.port }.toSet()
        val banners = open.joinToString(" ") { it.banner.lowercase() }
        return when {
            "ubuntu" in banners || "debian" in banners || "openssh" in banners -> "Linux (Debian/Ubuntu)"
            "windows" in banners || "microsoft" in banners || 445 in openNums || 3389 in openNums -> "Windows"
            548 in openNums || 62078 in openNums || "apple" in banners -> "macOS / iOS"
            5555 in openNums -> "Android"
            "routeros" in banners || "openwrt" in banners || (53 in openNums && 1900 in openNums) -> "Router / Embedded OS"
            ttl != null && ttl > 128 -> "Network Appliance / Cisco"
            ttl != null && ttl in 65..128 -> "Windows"
            22 in openNums -> "Linux / Unix"
            else -> "Unknown"
        }
    }

    private fun guessCommonService(port: Int): String = when (port) {
        22 -> "ssh"
        80 -> "http"
        443 -> "https"
        445 -> "microsoft-ds"
        3306 -> "mysql"
        3389 -> "ms-wbt-server"
        6379 -> "redis"
        8080 -> "http-proxy"
        8443 -> "https-alt"
        else -> "tcp-$port"
    }

    data class NormalizedScanTarget(
        val host: String,
        val cidr: String? = null,
        val explicitPort: Int? = null
    )

    companion object {
        private val CIDR_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}/\\d{1,2}$")

        fun normalizeScanTarget(rawTarget: String, fallback: String = "192.168.1.1"): NormalizedScanTarget {
            val trimmed = rawTarget.trim()
            val noScheme = when {
                trimmed.startsWith("https://", ignoreCase = true) -> trimmed.substring(8)
                trimmed.startsWith("http://", ignoreCase = true) -> trimmed.substring(7)
                else -> trimmed
            }
            if (CIDR_REGEX.matches(noScheme)) {
                val ip = noScheme.substringBefore("/").ifBlank { fallback }
                return NormalizedScanTarget(host = ip, cidr = noScheme, explicitPort = null)
            }
            val authority = noScheme.substringBefore("/")
            val cleanHost = authority.substringBefore(":").ifBlank { fallback }
            val portPart = authority.substringAfter(":", "").toIntOrNull()?.takeIf { it in 1..65535 }
            return NormalizedScanTarget(host = cleanHost, cidr = null, explicitPort = portPart)
        }
    }
}
