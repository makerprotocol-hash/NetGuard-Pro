package com.example

import com.example.model.CveMatch
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.WifiFingerprint
import com.example.scanner.ThreatScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkSecurityLogicTest {

    @Test
    fun `threat score classifies risk levels accurately`() {
        assertEquals(RiskLevel.LOW, RiskLevel.fromScore(0))
        assertEquals(RiskLevel.LOW, RiskLevel.fromScore(30))
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(31))
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(60))
        assertEquals(RiskLevel.HIGH, RiskLevel.fromScore(61))
        assertEquals(RiskLevel.HIGH, RiskLevel.fromScore(80))
        assertEquals(RiskLevel.CRITICAL, RiskLevel.fromScore(81))
        assertEquals(RiskLevel.CRITICAL, RiskLevel.fromScore(100))
    }

    @Test
    fun `threat score calculator scores open ports, CVEs, SMBv1, and weak Wi-Fi`() {
        val ports = listOf(
            PortResult(
                port = 445,
                hostIp = "192.168.1.10",
                state = PortState.OPEN,
                service = "microsoft-ds",
                cveMatches = listOf(
                    CveMatch(
                        cveId = "CVE-2017-0144",
                        cvss = 9.8,
                        service = "smb",
                        port = 445,
                        description = "EternalBlue",
                        affected = "SMBv1",
                        patchUrl = "https://msrc.microsoft.com"
                    )
                )
            )
        )
        val wifi = WifiFingerprint(
            connected = true,
            ssid = "OpenNet",
            bssid = "00:11:22:33:44:55",
            securityType = "OPEN",
            rssiDbm = -50,
            frequencyMhz = 2412,
            bandLabel = "2.4 GHz",
            channel = 1,
            linkSpeedMbps = 72,
            localIp = "192.168.1.50",
            gatewayIp = "192.168.1.1",
            riskFlag = "Unencrypted"
        )

        val result = ThreatScoreCalculator.calculate(
            ports = ports,
            sslFindings = emptyList(),
            httpHeadersAudits = emptyList(),
            wifi = wifi,
            smbV1Exposed = true,
            routerAudit = null,
            bluetoothDevices = emptyList(),
            upnpDevices = emptyList(),
            externalIntel = emptyList()
        )

        // +2 (1 open port) + 10 (CVSS >= 9.0) + 20 (OPEN Wi-Fi) + 25 (SMBv1) = 57
        assertEquals(57, result.score)
        assertEquals(RiskLevel.MEDIUM, result.riskLevel)
        assertTrue(result.breakdown.any { it.contains("SMBv1") })
    }

    @Test
    fun `subnet calculator computes network broadcast and usable hosts`() {
        val info = com.example.scanner.NetworkToolsRunner.calculateSubnet("192.168.10.42/24").getOrThrow()
        assertEquals("192.168.10.0/24", info.cidrNormalized)
        assertEquals("192.168.10.0", info.networkIp)
        assertEquals("192.168.10.255", info.broadcastIp)
        assertEquals("192.168.10.1", info.firstHostIp)
        assertEquals("192.168.10.254", info.lastHostIp)
        assertEquals(254L, info.usableHosts)
        assertEquals("255.255.255.0", info.netmask)
        assertTrue(info.scopeLabel.contains("RFC 1918"))
    }

    @Test
    fun `telemetry distance conversion and oui lookup return expected values`() {
        val meters = com.example.scanner.NetworkTelemetryHelper.estimateDistanceMetersFromRssi(-60, 2412)
        val feet = com.example.scanner.NetworkTelemetryHelper.metersToFeet(meters)
        assertTrue(meters in 1.0..30.0)
        assertTrue(feet > meters * 3.0)
        assertEquals("Apple", com.example.scanner.NetworkTelemetryHelper.lookupVendor("A4:83:E7:01:02:03"))
        assertEquals("TP-Link", com.example.scanner.NetworkTelemetryHelper.lookupVendor("50:C7:BF:11:22:33"))
    }

    @Test
    fun `device classifier maps iphone 16, iphone x, and samsung galaxy models accurately`() {
        assertEquals("Apple iPhone 16 Pro", com.example.scanner.DeviceClassifier.mapHardwareModel("model=iPhone17,1"))
        assertEquals("Apple iPhone 16", com.example.scanner.DeviceClassifier.mapHardwareModel("iPhone17,3"))
        assertEquals("Apple iPhone X", com.example.scanner.DeviceClassifier.mapHardwareModel("iPhone10,6"))
        assertEquals("Samsung Galaxy S24 Ultra", com.example.scanner.DeviceClassifier.mapHardwareModel("SM-S928B"))
        assertTrue(com.example.scanner.DeviceClassifier.isRandomizedMac("DA:12:34:56:78:9A"))

        val richIphone = com.example.scanner.DeviceClassifier.resolveRichDeviceIdentity(
            ip = "192.168.1.114",
            mac = "A4:83:E7:11:22:33",
            isRouter = false,
            isThisDevice = false,
            wifi = null,
            routerAudit = null,
            upnpList = emptyList(),
            mdnsList = listOf(
                com.example.model.MdnsServiceInfo(
                    serviceName = "Alex iPhone (model=iPhone17,3)",
                    serviceType = "_companion-link._tcp.",
                    hostIp = "192.168.1.114",
                    port = 62078
                )
            ),
            netbiosName = null,
            rdnsHostname = null,
            hostPorts = listOf(PortResult(62078, "192.168.1.114", PortState.OPEN, "iphone-sync")),
            hostOsHint = null,
            bleDevices = emptyList()
        )
        assertTrue(richIphone.displayName.contains("Apple iPhone 16"))
        assertEquals("Apple iOS / iPadOS", richIphone.osGuess)
        assertEquals("Apple iPhone / iPad", richIphone.deviceType)
    }

    @Test
    fun `dynamic oui cache and vendor override resolve accurate manufacturer`() {
        com.example.scanner.DeviceClassifier.registerDynamicOuis(mapOf("001132" to "Synology Incorporated"))
        assertEquals("Synology Incorporated", com.example.scanner.DeviceClassifier.lookupVendor("00:11:32:AB:CD:EF"))
        assertEquals("Synology Incorporated", com.example.scanner.DeviceClassifier.lookupVendor("00-11-32-ab-cd-ef"))
        assertEquals("001132ABCDEF", com.example.scanner.OuiLookupRepository.normalizeMacHex("00:11:32:ab:cd:ef"))

        val resolved = com.example.scanner.DeviceClassifier.resolveRichDeviceIdentity(
            ip = "192.168.1.50",
            mac = "00:11:32:AB:CD:EF",
            isRouter = false,
            isThisDevice = false,
            wifi = null,
            routerAudit = null,
            upnpList = emptyList(),
            mdnsList = emptyList(),
            netbiosName = null,
            rdnsHostname = null,
            hostPorts = listOf(PortResult(445, "192.168.1.50", PortState.OPEN, "microsoft-ds")),
            hostOsHint = null,
            bleDevices = emptyList(),
            resolvedVendorOverride = "Synology Incorporated"
        )
        assertEquals("Synology Incorporated", resolved.vendor)
        assertTrue(resolved.displayName.contains("Synology Incorporated"))
    }

    @Test
    fun `telemetry helper does not fabricate remote distance or bandwidth load`() {
        assertEquals(0.0, com.example.scanner.NetworkTelemetryHelper.estimateDistanceMetersFromRssi(0, 0), 0.001)

        val (peerDist, peerSource) = com.example.scanner.NetworkTelemetryHelper.estimateLanPeerDistanceMeters(
            baseRouterMeters = 4.2,
            rttMs = 6L,
            bleRssi = null,
            isThisDevice = false,
            isRouter = false
        )
        assertEquals(0.0, peerDist, 0.001)
        assertTrue(peerSource.contains("No RF RSSI"))

        val (routerDistZero, routerSourceZero) = com.example.scanner.NetworkTelemetryHelper.estimateLanPeerDistanceMeters(
            baseRouterMeters = 0.0,
            rttMs = 2L,
            bleRssi = null,
            isThisDevice = false,
            isRouter = true
        )
        assertEquals(0.0, routerDistZero, 0.001)
        assertTrue(routerSourceZero.contains("Unmeasured"))

        val (bleDist, bleSrc) = com.example.scanner.NetworkTelemetryHelper.estimateLanPeerDistanceMeters(
            baseRouterMeters = 0.0,
            rttMs = 0L,
            bleRssi = -58,
            isThisDevice = false,
            isRouter = false
        )
        assertTrue(bleDist > 0.0)
        assertEquals("BLE Beacon RSSI", bleSrc)

        val (passiveTier, passiveScore, passiveNote) = com.example.scanner.NetworkTelemetryHelper.assessConnectionLoad(
            openPorts = emptyList(),
            rttMs = 5L,
            hasUpnp = false,
            mdnsTypes = emptyList(),
            isRouter = false,
            isThisDevice = false
        )
        assertEquals("Passive Host", passiveTier)
        assertEquals(0, passiveScore)
        assertTrue(passiveNote.contains("No open services probed"))

        val (portTier, portScore, _) = com.example.scanner.NetworkTelemetryHelper.assessConnectionLoad(
            openPorts = listOf(PortResult(445, "192.168.1.20", PortState.OPEN, "microsoft-ds")),
            rttMs = 3L,
            hasUpnp = false,
            mdnsTypes = emptyList(),
            isRouter = false,
            isThisDevice = false
        )
        assertEquals("Exposed File Share", portTier)
        assertTrue(portScore > 0)
    }
}
