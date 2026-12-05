package com.example.scanner

import com.example.model.BluetoothDeviceInfo
import com.example.model.ExternalIntelResult
import com.example.model.HeaderStatus
import com.example.model.HttpHeadersAudit
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.RouterAuditInfo
import com.example.model.SslInfo
import com.example.model.UpnpDeviceInfo
import com.example.model.WifiFingerprint

data class ThreatScoreComputation(
    val score: Int,
    val riskLevel: RiskLevel,
    val breakdown: List<String>
)

object ThreatScoreCalculator {

    fun calculate(
        ports: List<PortResult>,
        sslFindings: List<SslInfo>,
        httpHeadersAudits: List<HttpHeadersAudit>,
        wifi: WifiFingerprint?,
        smbV1Exposed: Boolean,
        routerAudit: RouterAuditInfo?,
        bluetoothDevices: List<BluetoothDeviceInfo>,
        upnpDevices: List<UpnpDeviceInfo>,
        externalIntel: List<ExternalIntelResult>
    ): ThreatScoreComputation {
        var score = 0
        val breakdown = mutableListOf<String>()

        val openPorts = ports.filter { it.state == PortState.OPEN }
        if (openPorts.isNotEmpty()) {
            val pts = openPorts.size * 2
            score += pts
            breakdown += "+$pts: ${openPorts.size} open port(s) (+2 each)"
        }

        val cves = openPorts.flatMap { it.cveMatches }.distinctBy { it.cveId }
        cves.forEach { cve ->
            val pts = when {
                cve.cvss >= 9.0 -> 10
                cve.cvss >= 7.0 -> 7
                cve.cvss >= 4.0 -> 4
                else -> 2
            }
            score += pts
            breakdown += "+$pts: ${cve.cveId} (CVSS ${cve.cvss})"
        }

        sslFindings.forEach { ssl ->
            if (ssl.expired) {
                score += 15
                breakdown += "+15: Expired TLS certificate on port ${ssl.port}"
            }
            if (ssl.selfSigned) {
                score += 8
                breakdown += "+8: Self-signed certificate on port ${ssl.port}"
            }
            if (ssl.weakProtocols.isNotEmpty()) {
                score += 10
                breakdown += "+10: Deprecated TLS ${ssl.weakProtocols.joinToString("/")} supported on port ${ssl.port}"
            }
            if (ssl.weakCiphers.isNotEmpty()) {
                score += 12
                breakdown += "+12: Weak cipher suites (${ssl.weakCiphers.take(2).joinToString()}) on port ${ssl.port}"
            }
        }

        httpHeadersAudits.firstOrNull()?.let { audit ->
            val hstsFail = audit.checks.any { it.headerName == "Strict-Transport-Security" && it.status == HeaderStatus.FAIL }
            val cspFail = audit.checks.any { it.headerName == "Content-Security-Policy" && it.status == HeaderStatus.FAIL }
            val xfoFail = audit.checks.any { it.headerName == "X-Frame-Options" && it.status == HeaderStatus.FAIL }
            if (hstsFail) {
                score += 5
                breakdown += "+5: Missing Strict-Transport-Security (HSTS)"
            }
            if (cspFail) {
                score += 3
                breakdown += "+3: Missing Content-Security-Policy (CSP)"
            }
            if (xfoFail) {
                score += 3
                breakdown += "+3: Missing X-Frame-Options"
            }
        }

        wifi?.let { w ->
            if (w.connected) {
                when {
                    w.securityType.equals("OPEN", ignoreCase = true) || w.securityType == "WEP" -> {
                        score += 20
                        breakdown += "+20: Unencrypted / WEP Wi-Fi network"
                    }
                    w.securityType == "WPA" -> {
                        score += 10
                        breakdown += "+10: Legacy WPA Wi-Fi encryption"
                    }
                }
            }
        }

        if (smbV1Exposed) {
            score += 25
            breakdown += "+25: SMBv1 exposed on port 445 (EternalBlue/WannaCry risk)"
        }

        routerAudit?.let { r ->
            if (r.wanAdminExposed) {
                score += 15
                breakdown += "+15: Router admin exposed on WAN"
            }
            if (r.adminReachable) {
                val isHttpsOnly = r.credentialAuditAdvisory.contains("https://", ignoreCase = true) &&
                    !r.credentialAuditAdvisory.contains("http://", ignoreCase = true)
                if (isHttpsOnly) {
                    score += 2
                    breakdown += "+2: HTTPS router admin portal reachable on LAN (${r.gatewayIp})"
                } else {
                    score += 5
                    breakdown += "+5: Unencrypted HTTP router admin portal on ${r.gatewayIp}"
                }
            }
        }

        val unpairedBle = bluetoothDevices.count { !it.paired }
        if (unpairedBle > 0) {
            val pts = minOf(unpairedBle * 3, 9)
            score += pts
            breakdown += "+$pts: $unpairedBle unpaired nearby BLE device(s)"
        }

        if (upnpDevices.isNotEmpty()) {
            val pts = minOf(upnpDevices.size * 5, 10)
            score += pts
            breakdown += "+$pts: ${upnpDevices.size} UPnP/SSDP service(s) advertising on LAN"
        }

        val extVulns = externalIntel.sumOf { it.vulns.size }
        if (extVulns > 0) {
            score += 10
            breakdown += "+10: External intelligence flagged $extVulns public vulnerability(ies)"
        }

        val capped = score.coerceIn(0, 100)
        return ThreatScoreComputation(
            score = capped,
            riskLevel = RiskLevel.fromScore(capped),
            breakdown = breakdown
        )
    }

    fun securityGradeForScore(score: Int): String = when (score.coerceIn(0, 100)) {
        in 0..10 -> "A+"
        in 11..20 -> "A"
        in 21..40 -> "B"
        in 41..60 -> "C"
        in 61..80 -> "D"
        else -> "F"
    }
}
