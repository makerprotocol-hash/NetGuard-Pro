package com.example.scanner

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.example.model.BluetoothDeviceInfo
import com.example.security.PermissionHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale
import kotlin.coroutines.resume

enum class WifiSecurityCategory(val label: String) {
    OPEN("OPEN"),
    WEP("WEP"),
    WPA("WPA"),
    WPA2("WPA2"),
    WPA3("WPA3"),
    ENTERPRISE("Enterprise")
}

enum class WifiDeviceKind(val label: String) {
    ROUTER("Router / Gateway"),
    PHONE_HOTSPOT("Phone Hotspot"),
    PRINTER_IOT("Printer / IoT AP"),
    HIDDEN_AP("Hidden Network")
}

data class NearbyWifiNetwork(
    val ssid: String,
    val bssid: String,
    val vendor: String,
    val deviceKind: WifiDeviceKind,
    val securityCategory: WifiSecurityCategory,
    val capabilitiesRaw: String,
    val rssiDbm: Int,
    val signalPercent: Int,
    val frequencyMhz: Int,
    val bandLabel: String,
    val channel: Int,
    val channelWidthMhz: Int,
    val wifiStandard: String,
    val estimatedMeters: Double,
    val estimatedFeet: Double,
    val isHidden: Boolean,
    val isConnected: Boolean,
    val hasWps: Boolean,
    val hasEvilTwinWarning: Boolean,
    val riskNotes: List<String>
) {
    val isOpen: Boolean get() = securityCategory == WifiSecurityCategory.OPEN
    val isSecure: Boolean get() = !isOpen && securityCategory != WifiSecurityCategory.WEP
}

data class ChannelCongestionStat(
    val channel: Int,
    val bandLabel: String,
    val apCount: Int,
    val avgRssi: Int
)

data class WifiSpectrumSnapshot(
    val timestampMillis: Long,
    val networks: List<NearbyWifiNetwork>,
    val bleDevices: List<BluetoothDeviceInfo>,
    val activeBssid: String,
    val openCount: Int,
    val secureCount: Int,
    val routerCount: Int,
    val phoneHotspotCount: Int,
    val iotCount: Int,
    val wpsExposedCount: Int,
    val evilTwinSsids: List<String>,
    val channels24: List<ChannelCongestionStat>,
    val channels5: List<ChannelCongestionStat>,
    val bestChannel24: Int,
    val bestChannel5: Int,
    val scanDurationMs: Long,
    val permissionMissingNote: String? = null
)

object WifiSpectrumScanner {

    @SuppressLint("MissingPermission")
    suspend fun scanNearbySpectrum(
        context: Context,
        includeBle: Boolean = true
    ): WifiSpectrumSnapshot = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val appContext = context.applicationContext
        val hasLoc = PermissionHelper.isLocationPermissionGranted(appContext)
        val hasWifi = PermissionHelper.isNearbyWifiGranted(appContext)
        val locEnabled = PermissionHelper.isLocationServicesEnabled(appContext)

        if (!hasLoc || !locEnabled) {
            val missingReason = when {
                !hasLoc -> "Grant Precise Location & Nearby Wi-Fi permission to discover nearby Wi-Fi routers, phones & open networks."
                !locEnabled -> "Turn ON Device Location (GPS) so Android allows reading nearby Wi-Fi BSSIDs and hotspots."
                else -> null
            }
            return@withContext WifiSpectrumSnapshot(
                timestampMillis = System.currentTimeMillis(),
                networks = emptyList(),
                bleDevices = emptyList(),
                activeBssid = "",
                openCount = 0,
                secureCount = 0,
                routerCount = 0,
                phoneHotspotCount = 0,
                iotCount = 0,
                wpsExposedCount = 0,
                evilTwinSsids = emptyList(),
                channels24 = emptyList(),
                channels5 = emptyList(),
                bestChannel24 = 0,
                bestChannel5 = 0,
                scanDurationMs = System.currentTimeMillis() - start,
                permissionMissingNote = missingReason
            )
        }

        val wm = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val activeBssid = runCatching {
            @Suppress("DEPRECATION")
            wm?.connectionInfo?.bssid.orEmpty()
        }.getOrDefault("")

        // Trigger active OS scan (falls back gracefully to cached scanResults if OS scan throttled)
        val wifiEnabled = wm?.isWifiEnabled == true
        val scanStartedOk = if (wm != null && wifiEnabled) {
            triggerActiveWifiScan(appContext, wm)
        } else false

        val rawResults: List<ScanResult> = runCatching {
            wm?.scanResults.orEmpty()
        }.getOrDefault(emptyList())

        // Detect duplicate SSIDs with differing BSSIDs / mixed security (potential Evil Twin or mesh)
        val ssidGroups = rawResults
            .map { extractSsid(it) to parseSecurity(it.capabilities) }
            .filter { it.first.isNotBlank() && it.first != "[Hidden SSID]" }
            .groupBy { it.first }
        val evilTwins = ssidGroups.filter { (_, pairs) ->
            val secKinds = pairs.map { it.second }.distinct()
            secKinds.size > 1 && WifiSecurityCategory.OPEN in secKinds
        }.keys.toList()

        val mapped = rawResults
            .distinctBy { it.BSSID.orEmpty().uppercase(Locale.US) }
            .map { sr ->
                val rawSsid = extractSsid(sr)
                val isHidden = rawSsid.isBlank()
                val displaySsid = if (isHidden) "[Hidden SSID]" else rawSsid
                val bssid = sr.BSSID.orEmpty().uppercase(Locale.US)
                val vendor = NetworkTelemetryHelper.lookupVendor(bssid)
                val security = parseSecurity(sr.capabilities)
                val capsRaw = sr.capabilities.orEmpty()
                val hasWps = capsRaw.contains("WPS", ignoreCase = true)
                val isEvilTwin = displaySsid in evilTwins
                val deviceKind = classifyApKind(displaySsid, vendor, isHidden, bssid)
                val freq = sr.frequency
                val band = when {
                    freq >= 5925 -> "6 GHz"
                    freq >= 4900 -> "5 GHz"
                    else -> "2.4 GHz"
                }
                val ch = frequencyToChannel(freq)
                val widthMhz = parseChannelWidth(sr)
                val standard = parseWifiStandard(sr)
                val rssi = sr.level
                val sigPct = (wm?.let { mgr ->
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val maxLvl = mgr.maxSignalLevel.coerceAtLeast(1)
                        (mgr.calculateSignalLevel(rssi) * 100) / maxLvl
                    } else {
                        @Suppress("DEPRECATION")
                        WifiManager.calculateSignalLevel(rssi, 100)
                    }
                } ?: 0).coerceIn(0, 100)
                val distM = NetworkTelemetryHelper.estimateDistanceMetersFromRssi(rssi, freq)
                val distFt = NetworkTelemetryHelper.metersToFeet(distM)
                val connected = activeBssid.isNotBlank() && bssid.equals(activeBssid, ignoreCase = true)

                val risks = buildList {
                    if (security == WifiSecurityCategory.OPEN) {
                        add("CRITICAL: Unencrypted Open Wi-Fi — traffic can be sniffed")
                    }
                    if (security == WifiSecurityCategory.WEP) {
                        add("CRITICAL: Broken WEP cipher crackable in seconds")
                    }
                    if (security == WifiSecurityCategory.WPA) {
                        add("HIGH: Legacy WPA1/TKIP susceptible to downgrade attacks")
                    }
                    if (hasWps) {
                        add("MEDIUM: WPS enabled (PIN brute-force exposure)")
                    }
                    if (isEvilTwin) {
                        add("HIGH: Same SSID seen with both Open & Encrypted APs (possible Evil Twin)")
                    }
                    if (deviceKind == WifiDeviceKind.PHONE_HOTSPOT && security == WifiSecurityCategory.OPEN) {
                        add("MEDIUM: Open mobile hotspot active nearby")
                    }
                }

                NearbyWifiNetwork(
                    ssid = displaySsid,
                    bssid = bssid.ifBlank { "Unknown" },
                    vendor = vendor,
                    deviceKind = deviceKind,
                    securityCategory = security,
                    capabilitiesRaw = capsRaw,
                    rssiDbm = rssi,
                    signalPercent = sigPct,
                    frequencyMhz = freq,
                    bandLabel = band,
                    channel = ch,
                    channelWidthMhz = widthMhz,
                    wifiStandard = standard,
                    estimatedMeters = distM,
                    estimatedFeet = distFt,
                    isHidden = isHidden,
                    isConnected = connected,
                    hasWps = hasWps,
                    hasEvilTwinWarning = isEvilTwin,
                    riskNotes = risks
                )
            }
            .sortedWith(compareByDescending<NearbyWifiNetwork> { it.isConnected }.thenByDescending { it.rssiDbm })

        val bleList = if (includeBle) {
            runCatching { LocalNetworkModules(appContext).scanBluetoothLe(durationMs = 2_400L) }.getOrDefault(emptyList())
        } else emptyList()

        val ch24List = listOf(1, 3, 6, 9, 11).map { ch ->
            val hits = mapped.filter { it.bandLabel == "2.4 GHz" && kotlin.math.abs(it.channel - ch) <= 2 }
            ChannelCongestionStat(
                channel = ch,
                bandLabel = "2.4 GHz",
                apCount = hits.size,
                avgRssi = if (hits.isNotEmpty()) hits.map { it.rssiDbm }.average().toInt() else -100
            )
        }
        val best24 = if (mapped.isEmpty()) 0 else {
            listOf(1, 6, 11).minByOrNull { nonOverlap ->
                mapped.count { it.bandLabel == "2.4 GHz" && kotlin.math.abs(it.channel - nonOverlap) <= 2 }
            } ?: 0
        }

        val ch5Candidates = listOf(36, 40, 44, 48, 149, 153, 157, 161)
        val ch5List = ch5Candidates.map { ch ->
            val hits = mapped.filter { it.bandLabel == "5 GHz" && it.channel == ch }
            ChannelCongestionStat(
                channel = ch,
                bandLabel = "5 GHz",
                apCount = hits.size,
                avgRssi = if (hits.isNotEmpty()) hits.map { it.rssiDbm }.average().toInt() else -100
            )
        }
        val best5 = if (mapped.isEmpty()) 0 else (ch5List.minByOrNull { it.apCount }?.channel ?: 0)

        val permNote = when {
            !wifiEnabled -> "Wi-Fi radio is turned OFF. Enable Wi-Fi to scan nearby access points."
            !hasWifi && mapped.isEmpty() -> "Grant Nearby Wi-Fi Devices permission for complete Wi-Fi scan results."
            mapped.isEmpty() && !scanStartedOk -> "Android OS throttled active Wi-Fi scanning and no cached APs were found. Wait ~30s or toggle Wi-Fi scan throttling in Developer Options."
            else -> null
        }

        WifiSpectrumSnapshot(
            timestampMillis = System.currentTimeMillis(),
            networks = mapped,
            bleDevices = bleList,
            activeBssid = activeBssid,
            openCount = mapped.count { it.isOpen || it.securityCategory == WifiSecurityCategory.WEP },
            secureCount = mapped.count { it.isSecure },
            routerCount = mapped.count { it.deviceKind == WifiDeviceKind.ROUTER },
            phoneHotspotCount = mapped.count { it.deviceKind == WifiDeviceKind.PHONE_HOTSPOT },
            iotCount = mapped.count { it.deviceKind == WifiDeviceKind.PRINTER_IOT },
            wpsExposedCount = mapped.count { it.hasWps },
            evilTwinSsids = evilTwins,
            channels24 = ch24List,
            channels5 = ch5List,
            bestChannel24 = best24,
            bestChannel5 = best5,
            scanDurationMs = System.currentTimeMillis() - start,
            permissionMissingNote = permNote
        )
    }

    private suspend fun triggerActiveWifiScan(context: Context, wm: WifiManager): Boolean {
        return withTimeoutOrNull(3_200L) {
            suspendCancellableCoroutine<Boolean> { cont ->
                val receiver = object : BroadcastReceiver() {
                    override fun onReceive(c: Context?, intent: Intent?) {
                        runCatching { context.unregisterReceiver(this) }
                        if (cont.isActive) cont.resume(true)
                    }
                }
                val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
                val registered = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
                    } else {
                        @Suppress("DEPRECATION")
                        context.registerReceiver(receiver, filter)
                    }
                    true
                }.getOrDefault(false)

                @Suppress("DEPRECATION")
                val started = runCatching { wm.startScan() }.getOrDefault(false)
                if (!started || !registered) {
                    if (registered) runCatching { context.unregisterReceiver(receiver) }
                    if (cont.isActive) cont.resume(started)
                    return@suspendCancellableCoroutine
                }
                cont.invokeOnCancellation {
                    runCatching { context.unregisterReceiver(receiver) }
                }
            }
        } ?: false
    }

    @Suppress("DEPRECATION")
    private fun extractSsid(sr: ScanResult): String {
        val raw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            sr.wifiSsid?.toString()?.trim('"').orEmpty()
        } else {
            sr.SSID.orEmpty().trim('"')
        }
        return if (raw.equals("<unknown ssid>", ignoreCase = true)) "" else raw
    }

    private fun parseSecurity(capabilities: String?): WifiSecurityCategory {
        val c = capabilities.orEmpty().uppercase(Locale.US)
        return when {
            "SAE" in c || "WPA3" in c -> WifiSecurityCategory.WPA3
            "EAP" in c -> WifiSecurityCategory.ENTERPRISE
            "WPA2" in c || "RSN" in c -> WifiSecurityCategory.WPA2
            "WPA" in c -> WifiSecurityCategory.WPA
            "WEP" in c -> WifiSecurityCategory.WEP
            else -> WifiSecurityCategory.OPEN
        }
    }

    private fun classifyApKind(
        ssid: String,
        vendor: String,
        isHidden: Boolean,
        bssid: String
    ): WifiDeviceKind {
        if (isHidden) return WifiDeviceKind.HIDDEN_AP
        val s = ssid.lowercase(Locale.US)
        val v = vendor.lowercase(Locale.US)
        val isPhoneName = listOf(
            "iphone", "galaxy", "pixel", "androidap", "android", "redmi", "xiaomi",
            "poco", "oneplus", "realme", "oppo", "vivo", "hotspot", "phone", "s21", "s22", "s23", "s24"
        ).any { it in s }
        val isRandomized = v.contains("private wi-fi") || v.contains("private / randomized") ||
            DeviceClassifier.isRandomizedMac(bssid)
        if (isPhoneName || (isRandomized && !s.contains("wifi") && !s.contains("5g"))) {
            return WifiDeviceKind.PHONE_HOTSPOT
        }
        val isPrinterOrIot = listOf(
            "direct-", "hp-print", "hp ", "canon", "epson", "brother", "roku",
            "chromecast", "ring-", "blink", "nest", "arlo", "gopro", "dji", "esp_"
        ).any { it in s } || "espressif" in v || "printer" in v || "roku" in v
        if (isPrinterOrIot) return WifiDeviceKind.PRINTER_IOT

        return WifiDeviceKind.ROUTER
    }

    private fun parseChannelWidth(sr: ScanResult): Int {
        return when (sr.channelWidth) {
            ScanResult.CHANNEL_WIDTH_40MHZ -> 40
            ScanResult.CHANNEL_WIDTH_80MHZ -> 80
            ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
            else -> 20
        }
    }

    private fun parseWifiStandard(sr: ScanResult): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return "Wi-Fi 4/5"
        return when (sr.wifiStandard) {
            ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5 (ac)"
            ScanResult.WIFI_STANDARD_11AX -> "Wi-Fi 6 (ax)"
            ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4 (n)"
            ScanResult.WIFI_STANDARD_11AD -> "Wi-Fi ad"
            ScanResult.WIFI_STANDARD_LEGACY -> "Legacy a/b/g"
            else -> if (Build.VERSION.SDK_INT >= 33 && sr.wifiStandard == 8) "Wi-Fi 7 (be)" else "Wi-Fi"
        }
    }

    private fun frequencyToChannel(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2407) / 5
        freq in 5180..5885 -> (freq - 5000) / 5
        freq in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }
}
