package com.example.model

import androidx.annotation.Keep
import com.example.ui.theme.ThemeMode
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

enum class AppLanguage(val label: String) {
    ENGLISH("English"),
    SPANISH("Español")
}

enum class ScanProfile(val label: String, val portCountDesc: String) {
    QUICK("Quick", "Top 20 ports"),
    STANDARD("Standard", "Top 100 ports"),
    FULL("Full", "Top 1000 ports"),
    AGGRESSIVE("Aggressive", "All 65,535 ports"),
    CUSTOM("Custom", "User-defined ports"),
    WEB_SERVER("Web Server", "HTTP/HTTPS/TLS & API"),
    IOT_DEVICE("IoT Device", "MQTT/UPnP/RTSP/Telnet"),
    PRINTER("Printer", "IPP/LPD/JetDirect/SNMP"),
    ROUTER("Router", "Gateway/SSH/DNS/UPnP"),
    FULL_AUDIT("Full Audit", "All modules + Top 1000")
}

enum class RiskLevel(val label: String) {
    LOW("LOW"),
    MEDIUM("MEDIUM"),
    HIGH("HIGH"),
    CRITICAL("CRITICAL");

    companion object {
        fun fromScore(score: Int): RiskLevel = when {
            score <= 30 -> LOW
            score <= 60 -> MEDIUM
            score <= 80 -> HIGH
            else -> CRITICAL
        }

        fun safeParse(raw: String?): RiskLevel =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: LOW
    }
}

enum class PortState {
    OPEN, CLOSED, FILTERED
}

enum class HeaderStatus {
    PASS, WARN, FAIL
}

data class ModuleFlags(
    val hostDiscovery: Boolean = true,
    val portScanner: Boolean = true,
    val bannerGrab: Boolean = true,
    val sslChecker: Boolean = true,
    val httpHeaders: Boolean = true,
    val dnsResolver: Boolean = true,
    val wifiFingerprint: Boolean = true,
    val bluetoothScan: Boolean = true,
    val upnpDiscovery: Boolean = true,
    val mdnsDiscovery: Boolean = true,
    val routerAudit: Boolean = true,
    val osFingerprint: Boolean = true,
    val smbCheck: Boolean = true,
    val cveCorrelation: Boolean = true,
    val externalIntel: Boolean = true
)

data class ScannerSettings(
    val timeoutMs: Int = 700,
    val maxConcurrency: Int = 100,
    val portRangeStart: Int = 1,
    val portRangeEnd: Int = 1024,
    val customPorts: List<Int> = listOf(22, 80, 443, 445, 3306, 3389, 6379, 8080, 8443),
    val shodanApiKey: String = "",
    val censysApiKey: String = "",
    val userGeminiApiKey: String = "",
    val userGeminiModel: String = "AUTO",
    val scheduledScansEnabled: Boolean = false,
    val scheduledIntervalHours: Int = 24,
    val scheduledProfile: ScanProfile = ScanProfile.QUICK,
    val scheduledWifiOnly: Boolean = true,
    val scheduledBatteryNotLow: Boolean = true,
    val scheduledRequiresCharging: Boolean = false,
    val scheduledAlertOnNewDevice: Boolean = true,
    val soundPingEnabled: Boolean = false,
    val hapticsEnabled: Boolean = true,
    val autoRunAi: Boolean = true,
    val maxSubnetHosts: Int = 254,
    val portRetryCount: Int = 0,
    val userAgent: String = "NetGuardPro/1.0",
    val useRootMode: Boolean = false,
    val dnsProvider: String = "Cloudflare (1.1.1.1)",
    val speedTestPayloadMb: Int = 10,
    val wifiAutoRefreshSec: Int = 0,
    val alertOpenWifi: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.DARK,
    val language: AppLanguage = AppLanguage.ENGLISH,
    val lastTarget: String = "192.168.1.1",
    val modules: ModuleFlags = ModuleFlags()
)

data class ScheduledAuditTelemetry(
    val lastRunTimestampMillis: Long = 0L,
    val lastTarget: String = "",
    val lastProfile: String = "",
    val lastStatus: String = "IDLE",
    val lastThreatScore: Int = -1,
    val scoreDelta: Int = 0,
    val newDeviceCount: Int = 0,
    val newOpenPortsCount: Int = 0,
    val triggerSource: String = ""
)

data class AuditDriftSummary(
    val hasBaseline: Boolean,
    val scoreDelta: Int,
    val newlyOpenedPorts: List<Int>,
    val closedPorts: List<Int>,
    val newDevices: List<ConnectedDeviceDetail>,
    val newCves: List<String>,
    val highRiskInitialFinding: Boolean = false
) {
    fun shouldNotify(alertOnNewDevice: Boolean): Boolean {
        if (!hasBaseline) return highRiskInitialFinding
        return scoreDelta > 0 ||
            newlyOpenedPorts.isNotEmpty() ||
            newCves.isNotEmpty() ||
            (alertOnNewDevice && newDevices.isNotEmpty())
    }
}

data class ScheduledWorkStatusUi(
    val enabled: Boolean = false,
    val intervalHours: Int = 24,
    val workerStateLabel: String = "DISABLED",
    val isRunningNow: Boolean = false,
    val nextRunMillis: Long = 0L,
    val runAttemptCount: Int = 0,
    val telemetry: ScheduledAuditTelemetry = ScheduledAuditTelemetry()
)

data class DiscoveredHost(
    val ip: String,
    val hostname: String,
    val mac: String = "",
    val reachableVia: String = "TCP/ICMP",
    val ttl: Int? = null,
    val rttMs: Long = 0L,
    val openPorts: List<Int> = emptyList(),
    val osGuess: String = "Unknown",
    val riskScore: Int = 0
)

data class CveMatch(
    val cveId: String,
    val cvss: Double,
    val service: String,
    val port: Int,
    val description: String,
    val affected: String,
    val patchUrl: String
)

data class PortResult(
    val port: Int,
    val hostIp: String,
    val state: PortState,
    val service: String,
    val banner: String = "",
    val responseTimeMs: Long = 0L,
    val cveMatches: List<CveMatch> = emptyList()
)

data class SslInfo(
    val port: Int,
    val host: String,
    val subject: String,
    val issuer: String,
    val sanList: List<String>,
    val validFrom: String,
    val validUntil: String,
    val daysRemaining: Long,
    val serialNumber: String,
    val signatureAlgorithm: String,
    val supportedProtocols: List<String>,
    val weakProtocols: List<String>,
    val cipherSuites: List<String>,
    val weakCiphers: List<String>,
    val selfSigned: Boolean,
    val expired: Boolean,
    val hostnameMatch: Boolean,
    val ctLogEntriesCount: Int = 0,
    val ctIssuers: List<String> = emptyList()
)

data class HttpHeaderCheck(
    val headerName: String,
    val value: String?,
    val status: HeaderStatus,
    val recommendation: String
)

data class HttpHeadersAudit(
    val url: String,
    val statusCode: Int,
    val serverBanner: String,
    val score: Int,
    val checks: List<HttpHeaderCheck>
)

data class DnsRecordEntry(
    val type: String,
    val name: String,
    val value: String,
    val ttl: Int
)

data class DnsRecordsResult(
    val domain: String,
    val records: List<DnsRecordEntry>,
    val dnssecValidated: Boolean,
    val dohCrossVerified: Boolean,
    val resolvedIps: List<String>
)

data class WifiFingerprint(
    val connected: Boolean,
    val ssid: String,
    val bssid: String,
    val securityType: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val bandLabel: String,
    val channel: Int,
    val linkSpeedMbps: Int,
    val localIp: String,
    val gatewayIp: String,
    val riskFlag: String?,
    val dnsServers: List<String> = emptyList(),
    val subnetMask: String = "",
    val estimatedDistanceMeters: Double = 0.0,
    val localRxBytesPerSec: Long = 0L,
    val localTxBytesPerSec: Long = 0L
)

data class ConnectedDeviceDetail(
    val ip: String,
    val mac: String,
    val deviceName: String,
    val vendor: String,
    val deviceType: String,
    val osGuess: String,
    val reachableVia: String,
    val firstSeenMillis: Long,
    val lastSeenMillis: Long,
    val rttMs: Long,
    val estimatedDistanceMeters: Double,
    val distanceSource: String,
    val connectionEatLevel: String,
    val connectionEatScore: Int,
    val estimatedActivityNote: String,
    val openPorts: List<PortResult> = emptyList(),
    val potentialThreats: List<String> = emptyList(),
    val riskScore: Int = 0,
    val isRouter: Boolean = false,
    val isThisDevice: Boolean = false,
    val modelGuess: String = "",
    val isRandomizedMac: Boolean = false
)

data class BluetoothDeviceInfo(
    val name: String,
    val address: String,
    val rssi: Int,
    val serviceUuids: List<String>,
    val paired: Boolean
)

data class UpnpDeviceInfo(
    val friendlyName: String,
    val modelName: String,
    val manufacturer: String,
    val ip: String,
    val serverHeader: String,
    val locationUrl: String,
    val advertisedPorts: List<Int>
)

data class MdnsServiceInfo(
    val serviceName: String,
    val serviceType: String,
    val hostIp: String,
    val port: Int
)

data class RouterAuditInfo(
    val gatewayIp: String,
    val adminReachable: Boolean,
    val serverBanner: String,
    val pageTitle: String,
    val vendorGuess: String,
    val firmwareHint: String,
    val upnpEnabled: Boolean,
    val wanAdminExposed: Boolean,
    val credentialAuditAdvisory: String
)

data class ExternalIntelResult(
    val provider: String,
    val ip: String,
    val openPorts: List<Int>,
    val vulns: List<String>,
    val tags: List<String>,
    val org: String,
    val lastSeen: String,
    val reportUrl: String,
    val error: String? = null
)

data class ScanReport(
    val localId: String,
    val cloudId: String? = null,
    val target: String,
    val resolvedTargetIp: String,
    val profile: ScanProfile,
    val timestampMillis: Long,
    val durationMillis: Long,
    val threatScore: Int,
    val riskLevel: RiskLevel,
    val summary: String,
    val osGuess: String,
    val smbV1Exposed: Boolean,
    val discoveredHosts: List<DiscoveredHost>,
    val ports: List<PortResult>,
    val sslFindings: List<SslInfo>,
    val httpHeadersAudits: List<HttpHeadersAudit>,
    val dnsResult: DnsRecordsResult?,
    val wifiFingerprint: WifiFingerprint?,
    val bluetoothDevices: List<BluetoothDeviceInfo>,
    val upnpDevices: List<UpnpDeviceInfo>,
    val mdnsServices: List<MdnsServiceInfo>,
    val routerAudit: RouterAuditInfo?,
    val externalIntel: List<ExternalIntelResult>,
    val threatBreakdown: List<String>,
    val connectedDevices: List<ConnectedDeviceDetail> = emptyList(),
    val rootPrivilegedUsed: Boolean = false,
    val aiReport: String? = null
) {
    val openPorts: List<PortResult> get() = ports.filter { it.state == PortState.OPEN }
    val allCves: List<CveMatch> get() = ports.flatMap { it.cveMatches }.distinctBy { it.cveId }
}

data class ScanDiffResult(
    val olderTarget: String,
    val newerTarget: String,
    val olderTimestamp: Long,
    val newerTimestamp: Long,
    val scoreDelta: Int,
    val newOpenPorts: List<Int>,
    val closedPorts: List<Int>,
    val headerChanges: List<String>,
    val newCves: List<String>,
    val resolvedCves: List<String>
)

@Keep
@IgnoreExtraProperties
data class FirestoreScanRecord(
    @DocumentId val id: String = "",
    val userId: String = "",
    val target: String = "",
    val profile: String = "",
    val threatScore: Long = 0L,
    val riskLevel: String = RiskLevel.LOW.name,
    val openPortsCount: Long = 0L,
    val cveCount: Long = 0L,
    val osGuess: String = "",
    val summary: String = "",
    val rawJson: String = "",
    val aiReport: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toCreatePayload(uid: String): Map<String, Any> {
        val map = mutableMapOf<String, Any?>(
            "userId" to uid,
            "target" to target.take(256).ifBlank { "unknown" },
            "profile" to profile.take(64).ifBlank { "Standard" },
            "threatScore" to threatScore.coerceIn(0L, 100L),
            "riskLevel" to RiskLevel.safeParse(riskLevel).name,
            "openPortsCount" to openPortsCount.coerceIn(0L, 65535L),
            "cveCount" to cveCount.coerceIn(0L, 10000L),
            "osGuess" to osGuess.take(128),
            "summary" to summary.take(4000),
            "rawJson" to rawJson.take(290000),
            "aiReport" to aiReport?.take(115000),
            "createdAt" to FieldValue.serverTimestamp(),
            "updatedAt" to FieldValue.serverTimestamp()
        )
        @Suppress("UNCHECKED_CAST")
        return map.filterValues { it != null } as Map<String, Any>
    }
}
