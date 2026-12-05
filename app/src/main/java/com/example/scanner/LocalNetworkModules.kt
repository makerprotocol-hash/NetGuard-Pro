package com.example.scanner

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.net.TrafficStats
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.example.model.BluetoothDeviceInfo
import com.example.model.MdnsServiceInfo
import com.example.model.RouterAuditInfo
import com.example.model.UpnpDeviceInfo
import com.example.model.WifiFingerprint
import com.example.security.PermissionHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.cert.X509Certificate
import java.util.Collections
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.coroutines.resume

class LocalNetworkModules(private val context: Context) {

    private val appContext = context.applicationContext

    suspend fun captureWifiFingerprint(): WifiFingerprint = withContext(Dispatchers.IO) {
        runCatching {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val wm = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val activeNetwork = cm.activeNetwork
            val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
            val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

            val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }
            val ipv4LinkAddr = linkProps?.linkAddresses?.firstOrNull { it.address is Inet4Address }
            val localIp = ipv4LinkAddr?.address?.hostAddress ?: "0.0.0.0"
            val subnetCidr = ipv4LinkAddr?.let { "${localIp}/${it.prefixLength}" }.orEmpty()
            val dnsServers = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()

            val gatewayIp = linkProps?.routes
                ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                ?.gateway?.hostAddress ?: deriveGatewayFromWifi(wm)

            val (rxBps, txBps) = measureTrafficRateBytesPerSec()

            if (!isWifi) {
                return@withContext WifiFingerprint(
                    connected = false,
                    ssid = "Not on Wi-Fi",
                    bssid = "N/A",
                    securityType = "N/A",
                    rssiDbm = 0,
                    frequencyMhz = 0,
                    bandLabel = "Cellular / Ethernet",
                    channel = 0,
                    linkSpeedMbps = 0,
                    localIp = localIp,
                    gatewayIp = gatewayIp,
                    riskFlag = null,
                    dnsServers = dnsServers,
                    subnetMask = subnetCidr,
                    estimatedDistanceMeters = 0.0,
                    localRxBytesPerSec = rxBps,
                    localTxBytesPerSec = txBps
                )
            }

            val hasLocationPerm = PermissionHelper.isLocationPermissionGranted(appContext)
            val hasNearbyWifi = PermissionHelper.isNearbyWifiGranted(appContext)
            val locationEnabled = PermissionHelper.isLocationServicesEnabled(appContext)

            // On Android 12+ (API 31+), NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) retrieves unredacted WifiInfo
            val callbackWifiInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && hasLocationPerm) {
                fetchWifiInfoWithLocationFlag(cm)
            } else null

            val transportInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                caps?.transportInfo as? WifiInfo
            } else null

            @Suppress("DEPRECATION")
            val legacyInfo = runCatching { wm.connectionInfo }.getOrNull()

            val wifiInfo = listOfNotNull(callbackWifiInfo, transportInfo, legacyInfo)
                .firstOrNull { info ->
                    val s = info.ssid.orEmpty().trim('"')
                    s.isNotBlank() && !s.equals("<unknown ssid>", ignoreCase = true)
                } ?: callbackWifiInfo ?: transportInfo ?: legacyInfo

            val rawSsidClean = wifiInfo?.ssid?.trim('"').orEmpty()
            val ssidUnredacted = rawSsidClean.isNotBlank() &&
                !rawSsidClean.equals("<unknown ssid>", ignoreCase = true)

            val resolvedSsid = when {
                !hasLocationPerm -> "Location Permission Required"
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNearbyWifi && !ssidUnredacted ->
                    "Nearby Wi-Fi Permission Required"
                !locationEnabled && !ssidUnredacted -> "Turn ON Device Location (GPS)"
                ssidUnredacted -> rawSsidClean
                else -> "Hidden / OS Protected SSID"
            }

            val rawBssid = wifiInfo?.bssid.orEmpty()
            val resolvedBssid = when {
                !hasLocationPerm -> "Permission Required"
                rawBssid.isBlank() || rawBssid == "02:00:00:00:00:00" -> {
                    if (!locationEnabled) "Location Toggle OFF" else "Unavailable"
                }
                else -> rawBssid
            }

            val rssi = wifiInfo?.rssi?.takeIf { it in -126..-1 } ?: 0
            val freq = wifiInfo?.frequency?.takeIf { it > 100 } ?: 0
            val speed = wifiInfo?.linkSpeed?.takeIf { it > 0 } ?: 0
            val band = when {
                freq >= 5925 -> "6 GHz"
                freq >= 4900 -> "5 GHz"
                freq > 0 -> "2.4 GHz"
                else -> "Unknown"
            }
            val channel = if (freq > 0) frequencyToChannel(freq) else 0
            val security = detectSecurityType(wifiInfo)
            val riskFlag = when {
                !hasLocationPerm -> "INFO: Grant Precise Location permission to inspect SSID/BSSID & neighbor APs"
                !locationEnabled -> "INFO: Enable system Location (GPS) so Android allows reading Wi-Fi BSSID"
                security.contains("OPEN", ignoreCase = true) -> "CRITICAL: Open unencrypted Wi-Fi"
                security == "WEP" -> "CRITICAL: Legacy WEP encryption"
                security == "WPA" -> "MEDIUM: Legacy WPA (TKIP) detected"
                else -> null
            }

            val distanceMeters = NetworkTelemetryHelper.estimateDistanceMetersFromRssi(rssi, freq)

            WifiFingerprint(
                connected = true,
                ssid = resolvedSsid,
                bssid = resolvedBssid,
                securityType = security,
                rssiDbm = rssi,
                frequencyMhz = freq,
                bandLabel = band,
                channel = channel,
                linkSpeedMbps = speed,
                localIp = localIp,
                gatewayIp = gatewayIp,
                riskFlag = riskFlag,
                dnsServers = dnsServers,
                subnetMask = subnetCidr,
                estimatedDistanceMeters = distanceMeters,
                localRxBytesPerSec = rxBps,
                localTxBytesPerSec = txBps
            )
        }.getOrElse {
            WifiFingerprint(
                connected = false,
                ssid = "Unavailable",
                bssid = "N/A",
                securityType = "UNKNOWN",
                rssiDbm = 0,
                frequencyMhz = 0,
                bandLabel = "Unknown",
                channel = 0,
                linkSpeedMbps = 0,
                localIp = "0.0.0.0",
                gatewayIp = "",
                riskFlag = null
            )
        }
    }

    private suspend fun measureTrafficRateBytesPerSec(): Pair<Long, Long> {
        val rx1 = TrafficStats.getTotalRxBytes()
        val tx1 = TrafficStats.getTotalTxBytes()
        if (rx1 == TrafficStats.UNSUPPORTED.toLong() || tx1 == TrafficStats.UNSUPPORTED.toLong()) {
            return 0L to 0L
        }
        delay(300L)
        val rx2 = TrafficStats.getTotalRxBytes()
        val tx2 = TrafficStats.getTotalTxBytes()
        val rxRate = ((rx2 - rx1).coerceAtLeast(0L) * 1000L) / 300L
        val txRate = ((tx2 - tx1).coerceAtLeast(0L) * 1000L) / 300L
        return rxRate to txRate
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private suspend fun fetchWifiInfoWithLocationFlag(cm: ConnectivityManager): WifiInfo? {
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        var registered = false
        var activeCallback: ConnectivityManager.NetworkCallback? = null
        return try {
            withTimeoutOrNull(900L) {
                suspendCancellableCoroutine { cont ->
                    val callback = object : ConnectivityManager.NetworkCallback(
                        FLAG_INCLUDE_LOCATION_INFO
                    ) {
                        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                            val info = caps.transportInfo as? WifiInfo
                            if (info != null && cont.isActive) {
                                cont.resume(info)
                            }
                        }

                        override fun onUnavailable() {
                            if (cont.isActive) cont.resume(null)
                        }
                    }
                    activeCallback = callback
                    registered = runCatching {
                        cm.registerNetworkCallback(request, callback)
                        true
                    }.getOrDefault(false)

                    if (!registered && cont.isActive) {
                        cont.resume(null)
                    }
                }
            }
        } finally {
            if (registered) {
                activeCallback?.let { cb ->
                    runCatching { cm.unregisterNetworkCallback(cb) }
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun scanBluetoothLe(durationMs: Long = 5_000L): List<BluetoothDeviceInfo> =
        withContext(Dispatchers.IO) {
            val canScan = PermissionHelper.isBluetoothPermissionGranted(appContext)
            if (!canScan) return@withContext emptyList()

            val btManager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
                ?: return@withContext emptyList()
            val adapter = btManager.adapter ?: return@withContext emptyList()
            if (!adapter.isEnabled) return@withContext emptyList()

            val canConnect = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                ContextCompat.checkSelfPermission(appContext, Manifest.permission.BLUETOOTH_CONNECT) ==
                    PackageManager.PERMISSION_GRANTED
            } else true

            val discovered = Collections.synchronizedMap(linkedMapOf<String, BluetoothDeviceInfo>())

            // Include paired Bluetooth devices first so bonded peripherals are always audited
            if (canConnect) {
                runCatching {
                    adapter.bondedDevices.orEmpty().forEach { dev ->
                        val addr = dev.address ?: return@forEach
                        val devName = runCatching { dev.name }.getOrNull() ?: "Paired Device"
                        val uuids = runCatching {
                            dev.uuids?.map { it.uuid.toString() } ?: emptyList()
                        }.getOrDefault(emptyList())
                        discovered[addr] = BluetoothDeviceInfo(
                            name = devName,
                            address = addr,
                            rssi = 0,
                            serviceUuids = uuids,
                            paired = true
                        )
                    }
                }
            }

            val scanner = adapter.bluetoothLeScanner
            if (scanner != null) {
                val callback = object : ScanCallback() {
                    override fun onScanResult(callbackType: Int, result: ScanResult) {
                        val dev = result.device ?: return
                        val addr = dev.address ?: return
                        val name = if (canConnect) {
                            runCatching { dev.name }.getOrNull()
                                ?: result.scanRecord?.deviceName
                                ?: "Unknown BLE"
                        } else {
                            result.scanRecord?.deviceName ?: "BLE Device"
                        }
                        val uuids = result.scanRecord?.serviceUuids?.map { it.uuid.toString() } ?: emptyList()
                        val paired = if (canConnect) {
                            runCatching { dev.bondState == BluetoothDevice.BOND_BONDED }.getOrDefault(false)
                        } else false

                        discovered[addr] = BluetoothDeviceInfo(
                            name = name,
                            address = addr,
                            rssi = result.rssi,
                            serviceUuids = uuids.ifEmpty { discovered[addr]?.serviceUuids.orEmpty() },
                            paired = paired
                        )
                    }
                }

                runCatching {
                    val settings = ScanSettings.Builder()
                        .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                        .build()
                    scanner.startScan(null, settings, callback)
                    delay(durationMs)
                    scanner.stopScan(callback)
                }
            }
            discovered.values.sortedByDescending { it.rssi }
        }

    suspend fun discoverUpnpSsdp(timeoutMs: Int = 2500): List<UpnpDeviceInfo> = withContext(Dispatchers.IO) {
        val wm = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = wm?.createMulticastLock("netguard_ssdp")?.apply {
            setReferenceCounted(false)
            runCatching { acquire() }
        }
        val results = linkedMapOf<String, UpnpDeviceInfo>()
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket().apply {
                soTimeout = timeoutMs
                broadcast = true
            }
            val msg = (
                "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\n" +
                    "ST: ssdp:all\r\n\r\n"
                ).toByteArray(Charsets.UTF_8)

            val group = InetAddress.getByName("239.255.255.250")
            socket.send(DatagramPacket(msg, msg.size, group, 1900))

            val deadline = System.currentTimeMillis() + timeoutMs
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < deadline) {
                val packet = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(packet)
                    val payload = String(packet.data, 0, packet.length, Charsets.UTF_8)
                    val ip = packet.address.hostAddress ?: continue
                    val headers = parseHttpHeadersBlock(payload)
                    val server = headers["server"] ?: "UPnP Device"
                    val location = headers["location"] ?: ""
                    val key = "$ip|$location"
                    if (!results.containsKey(key)) {
                        val port = location.substringAfter("://", "").substringAfter(":", "")
                            .substringBefore("/").toIntOrNull()
                        val xmlMeta = if (location.startsWith("http://", true) || location.startsWith("https://", true)) {
                            fetchUpnpXmlSummary(location, ip)
                        } else null
                        results[key] = UpnpDeviceInfo(
                            friendlyName = xmlMeta?.first?.ifBlank { null }
                                ?: server.substringBefore("/").ifBlank { "UPnP Node ($ip)" },
                            modelName = xmlMeta?.second?.ifBlank { null }
                                ?: headers["st"]?.substringAfterLast(":")
                                ?: "UPnP Service",
                            manufacturer = xmlMeta?.third?.ifBlank { null }
                                ?: server.substringBefore(" "),
                            ip = ip,
                            serverHeader = server,
                            locationUrl = location,
                            advertisedPorts = listOfNotNull(port, 1900).distinct()
                        )
                    }
                } catch (_: Exception) {
                    break
                }
            }
        } catch (_: Exception) {
        } finally {
            runCatching { socket?.close() }
            runCatching { if (lock?.isHeld == true) lock.release() }
        }
        results.values.toList()
    }

    private fun fetchUpnpXmlSummary(locationUrl: String, expectedSenderIp: String): Triple<String, String, String>? = runCatching {
        val url = java.net.URL(locationUrl)
        val scheme = url.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return@runCatching null

        val host = url.host.orEmpty()
        if (host.isBlank()) return@runCatching null
        val resolved = InetAddress.getByName(host)
        val resolvedIp = resolved.hostAddress.orEmpty()
        if (resolvedIp == "169.254.169.254" || resolved.isLoopbackAddress) return@runCatching null
        if (!resolved.isSiteLocalAddress && !resolved.isLinkLocalAddress) return@runCatching null
        if (expectedSenderIp.isNotBlank() && resolvedIp != expectedSenderIp) return@runCatching null

        val conn = (url.openConnection() as java.net.HttpURLConnection).apply {
            connectTimeout = 550
            readTimeout = 600
            instanceFollowRedirects = false
            requestMethod = "GET"
        }
        try {
            if (conn.responseCode !in 200..299) return@runCatching null
            val xml = conn.inputStream.bufferedReader().use { reader ->
                val buf = CharArray(8192)
                val read = reader.read(buf)
                if (read > 0) String(buf, 0, read) else ""
            }
            fun tag(name: String): String = Regex("<$name[^>]*>(.*?)</$name>", RegexOption.IGNORE_CASE)
                .find(xml)?.groupValues?.getOrNull(1)?.trim().orEmpty()
            val friendly = tag("friendlyName")
            val model = listOf(tag("modelName"), tag("modelNumber")).filter { it.isNotBlank() }.distinct().joinToString(" ")
            val mfg = tag("manufacturer")
            if (friendly.isNotBlank() || model.isNotBlank() || mfg.isNotBlank()) Triple(friendly, model, mfg) else null
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    suspend fun discoverMdnsServices(timeoutMs: Long = 3500L): List<MdnsServiceInfo> =
        withContext(Dispatchers.IO) {
            val wm = runCatching { appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager }.getOrNull()
            val lock = runCatching {
                wm?.createMulticastLock("netguard_mdns")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.getOrNull()

            try {
                // Run direct multicast mDNS query first so Apple/Google/printer TXT models always work even if NsdManager fails
                val directMdns = runCatching { DeviceClassifier.queryMdnsMulticast(timeoutMs = 1100) }
                    .getOrDefault(emptyList())

                val nsd = runCatching { appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager }.getOrNull()
                if (nsd == null) {
                    return@withContext directMdns
                }

                val types = listOf(
                    "_companion-link._tcp.",
                    "_apple-mobdev2._tcp.",
                    "_device-info._tcp.",
                    "_airplay._tcp.",
                    "_raop._tcp.",
                    "_googlecast._tcp.",
                    "_adb-tls-connect._tcp.",
                    "_androidtvremote2._tcp.",
                    "_workstation._tcp.",
                    "_http._tcp.",
                    "_https._tcp.",
                    "_ipp._tcp.",
                    "_printer._tcp.",
                    "_ssh._tcp.",
                    "_smb._tcp.",
                    "_hap._tcp."
                )
                val rawFound = Collections.synchronizedMap(linkedMapOf<String, NsdServiceInfo>())
                val perTypeWindow = (timeoutMs / types.size).coerceIn(200L, 420L)

                for (svcType in types) {
                    runCatching {
                        withTimeoutOrNull(perTypeWindow) {
                            suspendCancellableCoroutine<Unit> { cont ->
                                val stopped = java.util.concurrent.atomic.AtomicBoolean(false)
                                var listenerRef: NsdManager.DiscoveryListener? = null
                                fun safeStop() {
                                    if (stopped.compareAndSet(false, true)) {
                                        listenerRef?.let { l -> runCatching { nsd.stopServiceDiscovery(l) } }
                                    }
                                }

                                val listener = object : NsdManager.DiscoveryListener {
                                    override fun onDiscoveryStarted(regType: String) {}
                                    override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                                        val key = "${serviceInfo.serviceName}|$svcType"
                                        rawFound.putIfAbsent(key, serviceInfo)
                                    }
                                    override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
                                    override fun onDiscoveryStopped(serviceType: String) {
                                        stopped.set(true)
                                        if (cont.isActive) cont.resume(Unit)
                                    }
                                    override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                                        safeStop()
                                        if (cont.isActive) cont.resume(Unit)
                                    }
                                    override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                                        stopped.set(true)
                                        if (cont.isActive) cont.resume(Unit)
                                    }
                                }
                                listenerRef = listener
                                val started = runCatching {
                                    nsd.discoverServices(svcType, NsdManager.PROTOCOL_DNS_SD, listener)
                                    true
                                }.getOrDefault(false)
                                if (!started) {
                                    stopped.set(true)
                                    if (cont.isActive) cont.resume(Unit)
                                }
                                cont.invokeOnCancellation { safeStop() }
                            }
                        }
                    }
                }

                // Sequentially resolve top NsdServiceInfo items within a bounded budget
                val resolvedList = mutableListOf<MdnsServiceInfo>()
                runCatching {
                    withTimeoutOrNull(3200L) {
                        for ((key, info) in rawFound.entries.take(18)) {
                            val svcType = key.substringAfter("|").trimEnd('.')
                            val resolved = runCatching { resolveSingleNsdService(nsd, info) }.getOrNull() ?: info
                            @Suppress("DEPRECATION")
                            val hostAddr = resolved.host?.hostAddress ?: "local"
                            val svcPort = resolved.port.takeIf { it > 0 } ?: 5353
                            val attrs = runCatching {
                                resolved.attributes.entries.mapNotNull { (k, v) ->
                                    val valStr = v?.let { String(it, Charsets.UTF_8) }?.trim().orEmpty()
                                    if (valStr.isNotBlank() && k in setOf("model", "md", "fn", "am", "rpMd")) valStr else null
                                }
                            }.getOrDefault(emptyList())
                            val baseName = resolved.serviceName ?: info.serviceName
                            val enrichedName = if (attrs.isNotEmpty() && !baseName.contains(attrs.first(), true)) {
                                "$baseName (${attrs.first()})"
                            } else baseName
                            resolvedList += MdnsServiceInfo(
                                serviceName = enrichedName,
                                serviceType = svcType,
                                hostIp = hostAddr,
                                port = svcPort
                            )
                        }
                    }
                }
                (resolvedList + directMdns).distinctBy { "${it.hostIp}|${it.serviceName}" }
            } catch (_: Throwable) {
                emptyList()
            } finally {
                runCatching { if (lock?.isHeld == true) lock.release() }
            }
        }

    @Suppress("DEPRECATION")
    private suspend fun resolveSingleNsdService(
        nsd: NsdManager,
        info: NsdServiceInfo
    ): NsdServiceInfo? = withTimeoutOrNull(450L) {
        suspendCancellableCoroutine { cont ->
            nsd.resolveService(
                info,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        if (cont.isActive) cont.resume(null)
                    }

                    override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                        if (cont.isActive) cont.resume(serviceInfo)
                    }
                }
            )
        }
    }

    suspend fun auditRouterGateway(
        gatewayIp: String,
        upnpDevices: List<UpnpDeviceInfo>
    ): RouterAuditInfo? = withContext(Dispatchers.IO) {
        if (gatewayIp.isBlank() || gatewayIp == "0.0.0.0") return@withContext null

        var reachable = false
        var reachablePort = 80
        var serverBanner = ""
        var title = ""
        var firmwareHint = ""

        for (port in listOf(80, 8080, 443, 8443)) {
            val response = readGatewayHttpInfo(gatewayIp, port, 1600)
            if (response != null) {
                reachable = true
                reachablePort = port
                serverBanner = response.first
                title = response.second
                firmwareHint = Regex("(v?\\d+\\.\\d+(?:\\.\\d+)*)").find("$serverBanner $title")?.value ?: ""
                break
            }
        }

        val scheme = if (reachablePort == 443 || reachablePort == 8443) "https" else "http"
        val vendor = guessRouterVendor("$serverBanner $title")
        val upnpOnGateway = upnpDevices.any { it.ip == gatewayIp }
        val advisory = if (reachable) {
            "Admin interface reachable at $scheme://$gatewayIp:$reachablePort. Verify default vendor passwords are changed, disable remote WAN management in router settings (not verifiable from inside LAN), and review UPnP port forwarding."
        } else {
            "Gateway web admin portal did not respond on ports 80/443/8080/8443. External WAN exposure cannot be verified from inside LAN."
        }

        RouterAuditInfo(
            gatewayIp = gatewayIp,
            adminReachable = reachable,
            serverBanner = serverBanner.ifBlank { "No HTTP Server header" },
            pageTitle = title.ifBlank { "Gateway Portal" },
            vendorGuess = vendor,
            firmwareHint = firmwareHint.ifBlank { "Undisclosed" },
            upnpEnabled = upnpOnGateway,
            wanAdminExposed = false,
            credentialAuditAdvisory = advisory
        )
    }

    private fun readGatewayHttpInfo(ip: String, port: Int, timeoutMs: Int): Pair<String, String>? {
        val isTls = port == 443 || port == 8443
        return runCatching {
            val sock: Socket = if (isTls) {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS").apply { init(null, trustAll, null) }
                (ctx.socketFactory.createSocket() as SSLSocket).apply {
                    connect(InetSocketAddress(ip, port), timeoutMs)
                    soTimeout = timeoutMs
                    startHandshake()
                }
            } else {
                Socket().apply {
                    connect(InetSocketAddress(ip, port), timeoutMs)
                    soTimeout = timeoutMs
                }
            }

            sock.use { s ->
                val out = s.getOutputStream()
                out.write("GET / HTTP/1.1\r\nHost: $ip\r\nConnection: close\r\nUser-Agent: NetGuardPro\r\n\r\n".toByteArray())
                out.flush()
                val reader = BufferedReader(InputStreamReader(s.getInputStream()))
                val sb = StringBuilder()
                var server = ""
                var lineCount = 0
                while (lineCount < 80) {
                    val line = reader.readLine() ?: break
                    lineCount++
                    if (line.startsWith("Server:", ignoreCase = true)) {
                        server = line.substringAfter(":").trim()
                    }
                    sb.append(line).append('\n')
                }
                val title = Regex("<title[^>]*>(.*?)</title>", RegexOption.IGNORE_CASE)
                    .find(sb.toString())?.groupValues?.getOrNull(1)?.trim().orEmpty()
                server to title
            }
        }.getOrNull()
    }

    private fun parseHttpHeadersBlock(raw: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        raw.lines().forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) {
                map[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }
        return map
    }

    @Suppress("DEPRECATION")
    private fun deriveGatewayFromWifi(wm: WifiManager): String {
        return runCatching {
            val gw = wm.dhcpInfo?.gateway ?: 0
            if (gw == 0) "" else {
                val bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(gw).array()
                InetAddress.getByAddress(bytes).hostAddress.orEmpty()
            }
        }.getOrDefault("")
    }

    private fun detectSecurityType(info: WifiInfo?): String {
        if (info == null) return "UNKNOWN"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.currentSecurityType) {
                WifiInfo.SECURITY_TYPE_OPEN -> "OPEN"
                WifiInfo.SECURITY_TYPE_WEP -> "WEP"
                WifiInfo.SECURITY_TYPE_PSK -> "WPA2-PSK"
                WifiInfo.SECURITY_TYPE_EAP -> "WPA2-Enterprise"
                WifiInfo.SECURITY_TYPE_SAE -> "WPA3-SAE"
                WifiInfo.SECURITY_TYPE_OWE -> "OWE (Enhanced Open)"
                WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
                WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> "WPA3-Enterprise"
                else -> "WPA2/WPA3"
            }
        }
        return "WPA2"
    }

    private fun frequencyToChannel(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2407) / 5
        freq in 5180..5885 -> (freq - 5000) / 5
        freq in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }

    private fun guessRouterVendor(text: String): String {
        val t = text.lowercase()
        return when {
            "mikrotik" in t || "routeros" in t -> "MikroTik"
            "asus" in t -> "ASUS"
            "netgear" in t -> "Netgear"
            "tp-link" in t || "tplink" in t -> "TP-Link"
            "linksys" in t -> "Linksys"
            "ubiquiti" in t || "unifi" in t || "edgeos" in t -> "Ubiquiti"
            "openwrt" in t || "luci" in t -> "OpenWrt"
            "fritz" in t -> "AVM FRITZ!Box"
            "cisco" in t -> "Cisco"
            "huawei" in t -> "Huawei"
            else -> "Generic Embedded Gateway"
        }
    }
}
