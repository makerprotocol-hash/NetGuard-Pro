package com.example

import com.example.data.remote.GeminiAnalysisRepository
import com.example.data.remote.maskEmailForLogs
import com.example.data.remote.maskUidForLogs
import com.example.export.ReportExporter
import com.example.model.ConnectedDeviceDetail
import com.example.model.CveMatch
import com.example.model.DiscoveredHost
import com.example.model.HeaderStatus
import com.example.model.HttpHeaderCheck
import com.example.model.HttpHeadersAudit
import com.example.model.MdnsServiceInfo
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.RouterAuditInfo
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.SslInfo
import com.example.model.UpnpDeviceInfo
import com.example.model.WifiFingerprint
import com.example.scanner.DeviceClassifier
import com.example.scanner.NetworkScannerEngine
import com.example.scanner.NetworkToolsRunner
import com.example.scanner.ThreatScoreCalculator
import com.example.ui.screens.validateScanTarget
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScannerAndSecurityLogicTest {

    @Test
    fun `threat score distinguishes HTTPS-only router portal from unencrypted HTTP and computes grade`() {
        val httpsRouter = RouterAuditInfo(
            gatewayIp = "192.168.1.1",
            adminReachable = true,
            serverBanner = "nginx",
            pageTitle = "Router Admin",
            vendorGuess = "ASUS",
            firmwareHint = "3.0.0.4",
            upnpEnabled = false,
            wanAdminExposed = false,
            credentialAuditAdvisory = "Admin portal reachable over https://192.168.1.1"
        )
        val httpRouter = httpsRouter.copy(
            credentialAuditAdvisory = "Unencrypted http://192.168.1.1 admin login"
        )

        val httpsScore = ThreatScoreCalculator.calculate(
            ports = emptyList(),
            sslFindings = emptyList(),
            httpHeadersAudits = emptyList(),
            wifi = null,
            smbV1Exposed = false,
            routerAudit = httpsRouter,
            bluetoothDevices = emptyList(),
            upnpDevices = emptyList(),
            externalIntel = emptyList()
        )
        val httpScore = ThreatScoreCalculator.calculate(
            ports = emptyList(),
            sslFindings = emptyList(),
            httpHeadersAudits = emptyList(),
            wifi = null,
            smbV1Exposed = false,
            routerAudit = httpRouter,
            bluetoothDevices = emptyList(),
            upnpDevices = emptyList(),
            externalIntel = emptyList()
        )

        assertEquals(2, httpsScore.score)
        assertEquals(5, httpScore.score)
        assertEquals("A+", ThreatScoreCalculator.securityGradeForScore(0))
        assertEquals("A+", ThreatScoreCalculator.securityGradeForScore(10))
        assertEquals("A", ThreatScoreCalculator.securityGradeForScore(20))
        assertEquals("B", ThreatScoreCalculator.securityGradeForScore(35))
        assertEquals("C", ThreatScoreCalculator.securityGradeForScore(55))
        assertEquals("D", ThreatScoreCalculator.securityGradeForScore(75))
        assertEquals("F", ThreatScoreCalculator.securityGradeForScore(95))
    }

    @Test
    fun `threat score accumulates TLS, HTTP header, and WAN exposure penalties and caps at 100`() {
        val ssl = SslInfo(
            port = 443,
            host = "10.0.0.10",
            subject = "CN=router.local",
            issuer = "CN=router.local",
            sanList = emptyList(),
            validFrom = "2020-01-01",
            validUntil = "2022-01-01",
            daysRemaining = -300,
            serialNumber = "01",
            signatureAlgorithm = "SHA256withRSA",
            supportedProtocols = listOf("TLSv1", "TLSv1.2"),
            weakProtocols = listOf("TLSv1"),
            cipherSuites = listOf("TLS_RSA_WITH_RC4_128_SHA"),
            weakCiphers = listOf("RC4"),
            selfSigned = true,
            expired = true,
            hostnameMatch = false
        )
        val headers = HttpHeadersAudit(
            url = "https://10.0.0.10",
            statusCode = 200,
            serverBanner = "Apache",
            score = 20,
            checks = listOf(
                HttpHeaderCheck("Strict-Transport-Security", null, HeaderStatus.FAIL, "Enable HSTS"),
                HttpHeaderCheck("Content-Security-Policy", null, HeaderStatus.FAIL, "Enable CSP"),
                HttpHeaderCheck("X-Frame-Options", null, HeaderStatus.FAIL, "Enable XFO")
            )
        )
        val cve = CveMatch("CVE-2024-9999", 9.8, "https", 443, "RCE", "All", "https://nvd.nist.gov")
        val ports = (1..15).map { idx ->
            PortResult(
                port = 8000 + idx,
                hostIp = "10.0.0.10",
                state = PortState.OPEN,
                service = "svc$idx",
                cveMatches = if (idx == 1) listOf(cve) else emptyList()
            )
        }
        val router = RouterAuditInfo(
            gatewayIp = "10.0.0.1",
            adminReachable = true,
            serverBanner = "httpd",
            pageTitle = "Admin",
            vendorGuess = "TP-Link",
            firmwareHint = "1.0",
            upnpEnabled = true,
            wanAdminExposed = true,
            credentialAuditAdvisory = "http://10.0.0.1 exposed"
        )

        val result = ThreatScoreCalculator.calculate(
            ports = ports,
            sslFindings = listOf(ssl),
            httpHeadersAudits = listOf(headers),
            wifi = null,
            smbV1Exposed = true,
            routerAudit = router,
            bluetoothDevices = emptyList(),
            upnpDevices = emptyList(),
            externalIntel = emptyList()
        )

        assertEquals(100, result.score)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun `subnet calculator handles edge prefixes and rejects malformed CIDRs`() {
        val host32 = NetworkToolsRunner.calculateSubnet("10.20.30.40/32").getOrThrow()
        assertEquals("10.20.30.40", host32.networkIp)
        assertEquals(1L, host32.usableHosts)
        assertEquals("255.255.255.255", host32.netmask)

        val p2p31 = NetworkToolsRunner.calculateSubnet("172.16.5.1/31").getOrThrow()
        assertEquals("172.16.5.0", p2p31.networkIp)
        assertEquals(2L, p2p31.usableHosts)
        assertTrue(p2p31.scopeLabel.contains("Class B"))

        val defaultPrefix = NetworkToolsRunner.calculateSubnet("8.8.8.8").getOrThrow()
        assertEquals("8.8.8.0/24", defaultPrefix.cidrNormalized)
        assertEquals("Public Routable IPv4", defaultPrefix.scopeLabel)

        assertTrue(NetworkToolsRunner.calculateSubnet("192.168.1.0/abc").isFailure)
        assertTrue(NetworkToolsRunner.calculateSubnet("192.168.1.0/33").isFailure)
        assertTrue(NetworkToolsRunner.calculateSubnet("999.168.1.1/24").isFailure)
        assertTrue(NetworkToolsRunner.calculateSubnet("").isFailure)
    }

    @Test
    fun `scan target validator accepts valid inputs and rejects malformed targets`() {
        assertNull(validateScanTarget("192.168.1.1"))
        assertNull(validateScanTarget("192.168.1.0/24"))
        assertNull(validateScanTarget("scanme.nmap.org"))
        assertNull(validateScanTarget("https://example.com:8443/health"))

        assertNotNull(validateScanTarget(""))
        assertNotNull(validateScanTarget("192.168.1.1 -oN out"))
        assertNotNull(validateScanTarget("192.168.1.0/99"))
        assertNotNull(validateScanTarget("192.168.1.0/abc"))
        assertNotNull(validateScanTarget("300.168.1.1"))
        assertNotNull(validateScanTarget("bad host!"))
    }

    @Test
    fun `scanner target normalizer strips URL scheme path and explicit port without breaking CIDR`() {
        val urlWithPort = NetworkScannerEngine.normalizeScanTarget("https://example.com:8443/health")
        assertEquals("example.com", urlWithPort.host)
        assertNull(urlWithPort.cidr)
        assertEquals(8443, urlWithPort.explicitPort)

        val ipWithPort = NetworkScannerEngine.normalizeScanTarget("192.168.1.10:8080")
        assertEquals("192.168.1.10", ipWithPort.host)
        assertNull(ipWithPort.cidr)
        assertEquals(8080, ipWithPort.explicitPort)

        val cidr = NetworkScannerEngine.normalizeScanTarget("192.168.1.0/24")
        assertEquals("192.168.1.0", cidr.host)
        assertEquals("192.168.1.0/24", cidr.cidr)
        assertNull(cidr.explicitPort)
    }

    @Test
    fun `csv cell escaper neutralizes formula injection and preserves normal values`() {
        assertEquals("'=cmd|' /C calc'!A0", ReportExporter.escapeCsvCell("=cmd|' /C calc'!A0"))
        assertEquals("\"'=cmd|' /C calc'!A0\"", ReportExporter.escapeCsvCell("=cmd|' /C calc'!A0", quoteAlways = true))
        assertEquals("'+1+1", ReportExporter.escapeCsvCell("+1+1"))
        assertEquals("'-2+3", ReportExporter.escapeCsvCell("-2+3"))
        assertEquals("'@SUM(A1:A2)", ReportExporter.escapeCsvCell("@SUM(A1:A2)"))
        assertEquals("\"HTTP, \"\"Apache\"\"\"", ReportExporter.escapeCsvCell("HTTP, \"Apache\""))
        assertEquals("192.168.1.10", ReportExporter.escapeCsvCell("192.168.1.10"))
    }

    @Test
    fun `privacy redaction masks RFC1918 IPs, MACs, SSID, BSSID and avoids leaked hosting URLs`() {
        val sample = sampleScanReport()
        val redacted = ReportExporter.redactReport(sample)

        assertEquals("192.168.***.***", redacted.target)
        assertEquals("192.168.***.***", redacted.resolvedTargetIp)
        assertEquals("[REDACTED_SSID]", redacted.wifiFingerprint?.ssid)
        assertEquals("A4:83:E7:**:**:11", redacted.wifiFingerprint?.bssid)
        assertEquals("192.168.***.***", redacted.wifiFingerprint?.gatewayIp)
        assertEquals("00:11:22:**:**:55", redacted.connectedDevices.first().mac)
        assertFalse(redacted.aiReport.orEmpty().contains("192.168.1.42"))
        assertTrue(redacted.aiReport.orEmpty().contains("192.168.***.***"))

        val shareUri = ReportExporter.buildReportShareUrl(sample, redactSensitive = true)
        assertTrue(shareUri.startsWith("netguardpro://report/"))
        assertFalse(shareUri.contains("web.app"))
        assertFalse(shareUri.contains("gen-lang-client"))
        assertFalse(shareUri.contains("192.168.1.42"))

        val plainRedacted = ReportExporter.buildPlainTextReport(sample, redactSensitive = true)
        assertTrue(plainRedacted.contains("Privacy Mode:   REDACTED"))
        assertFalse(plainRedacted.contains("MyHomeWiFi"))
    }

    @Test
    fun `log masking functions redact emails and uids`() {
        assertEquals("a***@gmail.com", maskEmailForLogs("analyst@gmail.com"))
        assertEquals("***", maskEmailForLogs("x@y.com"))
        assertEquals("", maskEmailForLogs(null))
        assertEquals("uid1***", maskUidForLogs("uid1234567890"))
        assertEquals("***", maskUidForLogs("abc"))
    }

    @Test
    fun `device classifier detects randomized MACs and normalizes formatting`() {
        assertTrue(DeviceClassifier.isRandomizedMac("02:11:22:33:44:55"))
        assertTrue(DeviceClassifier.isRandomizedMac("06-AA-BB-CC-DD-EE"))
        assertTrue(DeviceClassifier.isRandomizedMac("0A:11:22:33:44:55"))
        assertTrue(DeviceClassifier.isRandomizedMac("FE:11:22:33:44:55"))
        assertFalse(DeviceClassifier.isRandomizedMac("A4:83:E7:11:22:33"))
        assertEquals("Private Wi-Fi MAC (Phone/Tablet)", DeviceClassifier.lookupVendor("02:99:88:77:66:55"))
        assertEquals("Apple", DeviceClassifier.lookupVendor("a4-83-e7-11-22-33"))
    }

    @Test
    fun `gemini error sanitizer masks personal API keys and query secrets`() {
        val leaked = "HTTP 403 for AIzaSyDummySecretTokenValue1234567890?key=abc123"
        val sanitized = GeminiAnalysisRepository.sanitizeApiKeyError(leaked, "AIzaSyDummySecretTokenValue1234567890")
        assertFalse(sanitized.contains("AIzaSyDummySecretTokenValue1234567890"))
        assertFalse(sanitized.contains("key=abc123"))
        assertTrue(sanitized.contains("[REDACTED_KEY]"))
    }

    companion object {
        fun sampleScanReport(): ScanReport = ScanReport(
            localId = "local-1234",
            cloudId = "cloud-9999",
            target = "192.168.1.42",
            resolvedTargetIp = "192.168.1.42",
            profile = ScanProfile.STANDARD,
            timestampMillis = 1_760_000_000_000L,
            durationMillis = 1250L,
            threatScore = 45,
            riskLevel = RiskLevel.MEDIUM,
            summary = "Host 192.168.1.42 has SSH and HTTP open",
            osGuess = "Linux",
            smbV1Exposed = false,
            discoveredHosts = listOf(
                DiscoveredHost(
                    ip = "192.168.1.42",
                    hostname = "nas.local",
                    mac = "00:11:22:33:44:55",
                    openPorts = listOf(22, 80)
                )
            ),
            ports = listOf(
                PortResult(
                    port = 22,
                    hostIp = "192.168.1.42",
                    state = PortState.OPEN,
                    service = "ssh",
                    banner = "OpenSSH_8.9",
                    responseTimeMs = 12L
                )
            ),
            sslFindings = emptyList(),
            httpHeadersAudits = emptyList(),
            dnsResult = null,
            wifiFingerprint = WifiFingerprint(
                connected = true,
                ssid = "MyHomeWiFi",
                bssid = "A4:83:E7:00:00:11",
                securityType = "WPA2",
                rssiDbm = -48,
                frequencyMhz = 5180,
                bandLabel = "5 GHz",
                channel = 36,
                linkSpeedMbps = 433,
                localIp = "192.168.1.99",
                gatewayIp = "192.168.1.1",
                riskFlag = null
            ),
            bluetoothDevices = emptyList(),
            upnpDevices = listOf(
                UpnpDeviceInfo(
                    friendlyName = "MediaBox",
                    modelName = "MB-1",
                    manufacturer = "Acme",
                    ip = "192.168.1.42",
                    serverHeader = "UPnP/1.1",
                    locationUrl = "http://192.168.1.42:1900/desc.xml",
                    advertisedPorts = listOf(1900)
                )
            ),
            mdnsServices = listOf(
                MdnsServiceInfo("nas-ssh", "_ssh._tcp", "192.168.1.42", 22)
            ),
            routerAudit = RouterAuditInfo(
                gatewayIp = "192.168.1.1",
                adminReachable = true,
                serverBanner = "lighttpd",
                pageTitle = "Router",
                vendorGuess = "TP-Link",
                firmwareHint = "1.2",
                upnpEnabled = true,
                wanAdminExposed = false,
                credentialAuditAdvisory = "http://192.168.1.1 portal reachable"
            ),
            externalIntel = emptyList(),
            threatBreakdown = listOf("+5: Unencrypted HTTP router admin portal on 192.168.1.1"),
            connectedDevices = listOf(
                ConnectedDeviceDetail(
                    ip = "192.168.1.42",
                    mac = "00:11:22:33:44:55",
                    deviceName = "Synology NAS",
                    vendor = "Synology",
                    deviceType = "NAS",
                    osGuess = "Linux",
                    reachableVia = "TCP",
                    firstSeenMillis = 1_760_000_000_000L,
                    lastSeenMillis = 1_760_000_000_000L,
                    rttMs = 3L,
                    estimatedDistanceMeters = 2.5,
                    distanceSource = "Wi-Fi",
                    connectionEatLevel = "Moderate",
                    connectionEatScore = 30,
                    estimatedActivityNote = "Port 22"
                )
            ),
            aiReport = "Review host 192.168.1.42 with MAC 00:11:22:33:44:55."
        )
    }
}
