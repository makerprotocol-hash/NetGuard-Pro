package com.example.scanner

import android.content.Context
import com.example.model.ConnectedDeviceDetail
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RouterAuditInfo
import com.example.model.WifiFingerprint
import org.json.JSONObject
import java.util.Locale
import kotlin.math.abs
import kotlin.math.log10
import kotlin.math.pow

object NetworkTelemetryHelper {

    private const val PREFS_PRESENCE = "netguard_device_presence"
    private const val KEY_PRESENCE_JSON = "presence_first_seen_v1"

    private val ouiPrefixes = mapOf(
        "00:0C:29" to "VMware Virtual",
        "00:1A:2B" to "Ayecom / Gateway",
        "00:1B:63" to "Apple",
        "00:1C:B3" to "Apple",
        "00:1E:52" to "Apple",
        "00:25:00" to "Apple",
        "04:0C:CE" to "Apple",
        "28:CF:E9" to "Apple",
        "3C:15:C2" to "Apple",
        "60:F8:1D" to "Apple",
        "A4:83:E7" to "Apple",
        "F0:18:98" to "Apple",
        "00:17:88" to "Philips Hue (IoT)",
        "00:50:56" to "VMware ESXi",
        "08:00:27" to "VirtualBox",
        "0C:8B:FD" to "Intel",
        "14:91:82" to "Belkin / Wemo",
        "18:B4:30" to "Nest / Google",
        "24:0A:C4" to "Espressif IoT",
        "30:AE:A4" to "Espressif IoT",
        "3C:71:BF" to "Espressif IoT",
        "84:CC:A8" to "Espressif IoT",
        "A0:20:A6" to "Espressif IoT",
        "B4:E6:2D" to "Espressif IoT",
        "DC:4F:22" to "Espressif IoT",
        "18:FE:34" to "Espressif IoT",
        "1C:3B:F3" to "TP-Link",
        "50:C7:BF" to "TP-Link",
        "60:32:B1" to "TP-Link",
        "98:DA:C4" to "TP-Link",
        "B0:BE:76" to "TP-Link",
        "D8:07:B6" to "TP-Link",
        "E8:48:B8" to "TP-Link",
        "00:0F:E2" to "H3C / Huawei",
        "00:E0:FC" to "Huawei",
        "24:69:68" to "Huawei",
        "48:46:FB" to "Huawei",
        "AC:E2:D3" to "Huawei",
        "04:D4:C4" to "ASUS",
        "10:7B:44" to "ASUS",
        "2C:FD:A1" to "ASUS",
        "38:D5:47" to "ASUS",
        "AC:9E:17" to "ASUS",
        "B0:6E:BF" to "ASUS",
        "00:14:6C" to "Netgear",
        "20:4E:7F" to "Netgear",
        "28:C6:8E" to "Netgear",
        "44:94:FC" to "Netgear",
        "9C:3D:CF" to "Netgear",
        "A4:2B:8C" to "Netgear",
        "18:E8:29" to "Ubiquiti",
        "24:5A:4C" to "Ubiquiti",
        "44:D9:E7" to "Ubiquiti",
        "74:83:C2" to "Ubiquiti",
        "80:2A:A8" to "Ubiquiti",
        "FC:EC:DA" to "Ubiquiti",
        "4C:5E:0C" to "MikroTik",
        "64:D1:54" to "MikroTik",
        "B8:69:F4" to "MikroTik",
        "CC:2D:E0" to "MikroTik",
        "D4:CA:6D" to "MikroTik",
        "28:6C:07" to "Xiaomi",
        "34:CE:00" to "Xiaomi",
        "50:64:2B" to "Xiaomi",
        "64:09:80" to "Xiaomi",
        "78:11:DC" to "Xiaomi",
        "B8:27:EB" to "Raspberry Pi",
        "DC:A6:32" to "Raspberry Pi",
        "E4:5F:01" to "Raspberry Pi",
        "2C:CF:67" to "Raspberry Pi",
        "00:1E:C9" to "Dell",
        "D4:BE:D9" to "Dell",
        "00:1D:60" to "ASUS / Pegatron",
        "3C:97:0E" to "Lenovo / Wistron",
        "00:17:C4" to "HP Inc.",
        "3C:D9:2B" to "HP Inc.",
        "48:BA:4E" to "HP Printer",
        "00:12:FB" to "Samsung",
        "34:23:BA" to "Samsung",
        "5C:0A:5B" to "Samsung",
        "8C:77:12" to "Samsung",
        "BC:14:EF" to "Samsung",
        "44:65:0D" to "Amazon Echo",
        "68:37:E9" to "Amazon Device",
        "F0:27:2D" to "Amazon Device",
        "54:60:09" to "Google Nest/Cast",
        "F4:F5:D8" to "Google Cast",
        "D8:3A:DD" to "Raspberry Pi",
        "B0:A7:37" to "Roku",
        "DC:3A:5E" to "Roku",
        "00:0E:58" to "Sonos",
        "5C:AA:FD" to "Sonos",
        "AC:37:43" to "HTC / Android",
        "00:E0:4C" to "Realtek NIC"
    )

    fun lookupVendor(mac: String): String = DeviceClassifier.lookupVendor(mac)

    /**
     * Free-Space / Log-Distance Path Loss estimation from RSSI (dBm) & Frequency (MHz).
     */
    fun estimateDistanceMetersFromRssi(rssiDbm: Int, freqMhz: Int): Double {
        if (rssiDbm == 0) return 0.0
        val effectiveFreq = freqMhz.takeIf { it > 100 } ?: 2437
        val exp = (27.55 - (20.0 * log10(effectiveFreq.toDouble())) + abs(rssiDbm).toDouble()) / 20.0
        val rawMeters = 10.0.pow(exp)
        return rawMeters.coerceIn(0.4, 95.0)
    }

    fun estimateLanPeerDistanceMeters(
        baseRouterMeters: Double,
        rttMs: Long,
        bleRssi: Int?,
        isThisDevice: Boolean,
        isRouter: Boolean
    ): Pair<Double, String> {
        if (isRouter) {
            return if (baseRouterMeters > 0.0) {
                baseRouterMeters to "Wi-Fi AP RSSI"
            } else {
                0.0 to "Unmeasured (No Wi-Fi RSSI)"
            }
        }
        if (isThisDevice) {
            return 0.0 to "This Android Device"
        }
        if (bleRssi != null && bleRssi < 0) {
            return estimateDistanceMetersFromRssi(bleRssi, 2402) to "BLE Beacon RSSI"
        }
        val label = if (rttMs > 0L) {
            "LAN Peer (${rttMs}ms RTT • No RF RSSI)"
        } else {
            "LAN Peer (No RF RSSI)"
        }
        return 0.0 to label
    }

    fun metersToFeet(meters: Double): Double = meters * 3.28084

    fun assessConnectionLoad(
        openPorts: List<PortResult>,
        rttMs: Long,
        hasUpnp: Boolean,
        mdnsTypes: List<String>,
        isRouter: Boolean,
        isThisDevice: Boolean,
        localTotalBytesPerSec: Long = 0L
    ): Triple<String, Int, String> {
        if (isRouter) {
            val rttHint = if (rttMs > 0L) " • ${rttMs}ms gateway RTT" else ""
            return Triple(
                "Gateway Hub",
                0,
                "Routes upstream & downstream subnet traffic$rttHint"
            )
        }
        if (isThisDevice) {
            val kbps = localTotalBytesPerSec / 1024L
            val score = when {
                kbps > 2000 -> 88
                kbps > 400 -> 62
                kbps > 40 -> 34
                kbps > 0 -> 16
                else -> 0
            }
            val tier = when {
                score >= 75 -> "Heavy ($kbps KB/s)"
                score >= 45 -> "Moderate ($kbps KB/s)"
                kbps > 0 -> "Light ($kbps KB/s)"
                else -> "Idle (0 KB/s)"
            }
            return Triple(tier, score, "Live Android interface telemetry via TrafficStats")
        }

        val portNums = openPorts.filter { it.state == PortState.OPEN }.map { it.port }.toSet()
        if (portNums.isEmpty() && !hasUpnp && mdnsTypes.isEmpty()) {
            val note = if (rttMs > 0L) {
                "No open services probed (${rttMs}ms RTT)"
            } else {
                "ARP / Neighbor entry only"
            }
            return Triple("Passive Host", 0, note)
        }

        var score = 0
        val reasons = mutableListOf<String>()

        if (554 in portNums || 8008 in portNums || 8009 in portNums || 7000 in portNums || 32400 in portNums) {
            score += 45
            reasons += "Media / Video streaming ports"
        }
        if (445 in portNums || 139 in portNums || 2049 in portNums || 548 in portNums) {
            score += 35
            reasons += "SMB / NAS file sharing"
        }
        if (80 in portNums || 443 in portNums || 8080 in portNums || 8443 in portNums) {
            score += 20
            reasons += "Web / API HTTP ports"
        }
        if (22 in portNums || 3389 in portNums || 5900 in portNums) {
            score += 25
            reasons += "Remote desktop / SSH ports"
        }
        if (hasUpnp || mdnsTypes.any { "cast" in it || "airplay" in it }) {
            score += 15
            reasons += "Media cast / UPnP announce"
        }

        val finalScore = score.coerceIn(10, 100)
        val tier = when {
            554 in portNums || 8008 in portNums || 8009 in portNums || 7000 in portNums || 32400 in portNums ->
                "Exposed Media Ports"
            445 in portNums || 139 in portNums || 2049 in portNums || 548 in portNums ->
                "Exposed File Share"
            22 in portNums || 3389 in portNums || 5900 in portNums ->
                "Remote Admin Ports"
            80 in portNums || 443 in portNums || 8080 in portNums || 8443 in portNums ->
                "Active Web Ports"
            else -> "Service Discovered"
        }
        val rttSuffix = if (rttMs > 0L) " (${rttMs}ms RTT)" else ""
        val note = reasons.ifEmpty { listOf("${portNums.size} open port(s) / discovery banner") }
            .joinToString(" • ") + rttSuffix
        return Triple(tier, finalScore, note)
    }

    fun assessDeviceThreats(
        ports: List<PortResult>,
        isRouter: Boolean,
        routerAudit: RouterAuditInfo?,
        wifi: WifiFingerprint?,
        isThisDevice: Boolean
    ): List<String> {
        val threats = mutableListOf<String>()
        val openPorts = ports.filter { it.state == PortState.OPEN }
        val portSet = openPorts.map { it.port }.toSet()

        if (23 in portSet) threats += "CRITICAL: Telnet (23) transmits credentials in cleartext"
        if (21 in portSet) threats += "HIGH: Unencrypted FTP (21) exposed"
        if (445 in portSet) threats += "HIGH: SMB file sharing (445) exposed on LAN"
        if (5555 in portSet) threats += "CRITICAL: Android ADB over TCP (5555) open"
        if (5900 in portSet) threats += "HIGH: VNC remote screen sharing (5900) exposed"
        if (3389 in portSet) threats += "MEDIUM: RDP remote desktop (3389) exposed"
        if (6379 in portSet) threats += "CRITICAL: Unauthenticated Redis datastore (6379)"
        if (554 in portSet) threats += "MEDIUM: RTSP camera/media stream (554) accessible"
        if (1883 in portSet) threats += "MEDIUM: Unencrypted MQTT IoT broker (1883)"
        if (80 in portSet || 8080 in portSet) {
            threats += if (isRouter) {
                "MEDIUM: Plaintext HTTP router admin portal reachable"
            } else {
                "LOW: Unencrypted HTTP web service (80/8080)"
            }
        }

        val cves = openPorts.flatMap { it.cveMatches }.distinctBy { it.cveId }
        cves.take(4).forEach { c ->
            threats += "CVE ${c.cveId} (CVSS ${c.cvss}): ${c.service} on port ${c.port}"
        }

        if (isRouter && routerAudit != null) {
            if (routerAudit.upnpEnabled) threats += "MEDIUM: UPnP port mapping enabled on gateway"
            if (routerAudit.wanAdminExposed) threats += "CRITICAL: WAN remote router management exposed"
        }
        if ((isRouter || isThisDevice) && wifi?.riskFlag != null &&
            !wifi.riskFlag.startsWith("INFO:", ignoreCase = true)
        ) {
            threats += wifi.riskFlag
        }
        return threats.distinct()
    }

    fun updateAndGetFirstSeenMap(
        context: Context,
        devices: List<Pair<String, Long>> // key (mac or ip) -> nowMillis
    ): Map<String, Long> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_PRESENCE, Context.MODE_PRIVATE)
        val json = runCatching {
            JSONObject(prefs.getString(KEY_PRESENCE_JSON, "{}") ?: "{}")
        }.getOrElse { JSONObject() }

        val result = mutableMapOf<String, Long>()
        val staleCutoff = System.currentTimeMillis() - 7L * 24L * 60L * 60L * 1000L

        // Retain recent keys and insert missing keys
        val existingKeys = json.keys().asSequence().toList()
        for (k in existingKeys) {
            val v = json.optLong(k, 0L)
            if (v > staleCutoff) {
                result[k] = v
            } else {
                json.remove(k)
            }
        }

        devices.forEach { (key, now) ->
            if (key.isNotBlank()) {
                val firstSeen = result[key]?.takeIf { it > 0L } ?: now
                result[key] = firstSeen
                json.put(key, firstSeen)
            }
        }

        prefs.edit().putString(KEY_PRESENCE_JSON, json.toString()).apply()
        return result
    }

    fun formatDuration(durationMs: Long): String {
        val totalSecs = (durationMs / 1000L).coerceAtLeast(1L)
        val hours = totalSecs / 3600L
        val mins = (totalSecs % 3600L) / 60L
        val secs = totalSecs % 60L
        return when {
            hours > 0 -> String.format(Locale.US, "%dh %02dm %02ds", hours, mins, secs)
            mins > 0 -> String.format(Locale.US, "%dm %02ds", mins, secs)
            else -> String.format(Locale.US, "%ds", secs)
        }
    }

    fun calculateDeviceRiskScore(ports: List<PortResult>, threats: List<String>, isRouter: Boolean): Int {
        var score = ports.count { it.state == PortState.OPEN } * 5
        threats.forEach { t ->
            score += when {
                t.startsWith("CRITICAL") -> 35
                t.startsWith("HIGH") -> 22
                t.startsWith("MEDIUM") -> 12
                t.startsWith("CVE") -> 18
                else -> 6
            }
        }
        if (isRouter && score == 0) score = 10
        return score.coerceIn(0, 100)
    }

    fun inferDeviceType(
        name: String,
        vendor: String,
        openPorts: List<Int>,
        isRouter: Boolean,
        isThisDevice: Boolean
    ): String {
        if (isRouter) return "Gateway Router"
        if (isThisDevice) return "This Android Device"
        val lower = "$name $vendor".lowercase()
        return when {
            631 in openPorts || 9100 in openPorts || "printer" in lower || "hp printer" in lower -> "Network Printer"
            554 in openPorts || "camera" in lower || "espressif" in lower || 1883 in openPorts -> "IoT / Smart Camera"
            8008 in openPorts || 8009 in openPorts || "cast" in lower || "roku" in lower || "sonos" in lower || "apple tv" in lower -> "Media / Smart TV"
            445 in openPorts || 3389 in openPorts || 22 in openPorts -> "PC / Server / NAS"
            5555 in openPorts || "samsung" in lower || "xiaomi" in lower || "apple" in lower -> "Phone / Tablet"
            else -> "LAN Endpoint"
        }
    }
}
