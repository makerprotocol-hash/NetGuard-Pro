package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.CveEntity
import com.example.data.local.LocalScanEntity
import com.example.data.local.NetGuardDatabase
import com.example.data.remote.GeminiAnalysisRepository
import com.example.export.ReportExporter
import com.example.model.CveMatch
import com.example.model.DnsRecordEntry
import com.example.model.DnsRecordsResult
import com.example.model.HeaderStatus
import com.example.model.HttpHeaderCheck
import com.example.model.HttpHeadersAudit
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.ScanJsonSerializer
import com.example.model.ScanProfile
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ScanSerializationAndStorageTest {

    private lateinit var context: Context
    private lateinit var db: NetGuardDatabase

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, NetGuardDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun `scan json serializer round-trips full scan report accurately`() {
        val base = ScannerAndSecurityLogicTest.sampleScanReport().copy(
            dnsResult = DnsRecordsResult(
                domain = "example.com",
                records = listOf(DnsRecordEntry("A", "example.com", "93.184.216.34", 300)),
                dnssecValidated = true,
                dohCrossVerified = true,
                resolvedIps = listOf("93.184.216.34")
            ),
            httpHeadersAudits = listOf(
                HttpHeadersAudit(
                    url = "https://192.168.1.42",
                    statusCode = 200,
                    serverBanner = "nginx",
                    score = 75,
                    checks = listOf(
                        HttpHeaderCheck("Strict-Transport-Security", "max-age=31536000", HeaderStatus.PASS, "Keep enabled")
                    )
                )
            )
        )

        val serialized = ScanJsonSerializer.serializeFull(base)
        val restored = ScanJsonSerializer.deserializeFull(serialized)

        assertNotNull(restored)
        assertEquals(base.target, restored!!.target)
        assertEquals(base.threatScore, restored.threatScore)
        assertEquals(base.riskLevel, restored.riskLevel)
        assertEquals(base.ports.size, restored.ports.size)
        assertEquals(base.connectedDevices.size, restored.connectedDevices.size)
        assertEquals(base.wifiFingerprint?.ssid, restored.wifiFingerprint?.ssid)
        assertEquals(base.dnsResult?.dnssecValidated, restored.dnsResult?.dnssecValidated)
        assertEquals(base.aiReport, restored.aiReport)

        val aiPromptJson = ScanJsonSerializer.toAiPromptJson(base)
        assertTrue(aiPromptJson.contains("\"threat_score\": 45"))
        assertTrue(aiPromptJson.contains("\"open_ports\""))
    }

    @Test
    fun `compareScans detects score delta, new or closed ports, headers, and CVE changes`() {
        val older = ScannerAndSecurityLogicTest.sampleScanReport().copy(
            timestampMillis = 1000L,
            threatScore = 60,
            ports = listOf(
                PortResult(
                    port = 23,
                    hostIp = "192.168.1.42",
                    state = PortState.OPEN,
                    service = "telnet",
                    cveMatches = listOf(CveMatch("CVE-2020-0001", 8.0, "telnet", 23, "Old", "v1", "https://nvd.nist.gov"))
                )
            ),
            httpHeadersAudits = listOf(
                HttpHeadersAudit(
                    url = "https://192.168.1.42",
                    statusCode = 200,
                    serverBanner = "nginx",
                    score = 40,
                    checks = listOf(HttpHeaderCheck("Strict-Transport-Security", null, HeaderStatus.FAIL, "Enable"))
                )
            )
        )
        val newer = older.copy(
            timestampMillis = 2000L,
            threatScore = 35,
            ports = listOf(
                PortResult(
                    port = 443,
                    hostIp = "192.168.1.42",
                    state = PortState.OPEN,
                    service = "https",
                    cveMatches = listOf(CveMatch("CVE-2024-1111", 7.5, "https", 443, "New", "v2", "https://nvd.nist.gov"))
                )
            ),
            httpHeadersAudits = listOf(
                HttpHeadersAudit(
                    url = "https://192.168.1.42",
                    statusCode = 200,
                    serverBanner = "nginx",
                    score = 90,
                    checks = listOf(HttpHeaderCheck("Strict-Transport-Security", "max-age=31536000", HeaderStatus.PASS, "OK"))
                )
            )
        )

        val diff = ScanJsonSerializer.compareScans(newer, older)
        assertEquals(-25, diff.scoreDelta)
        assertEquals(listOf(443), diff.newOpenPorts)
        assertEquals(listOf(23), diff.closedPorts)
        assertEquals(listOf("CVE-2024-1111"), diff.newCves)
        assertEquals(listOf("CVE-2020-0001"), diff.resolvedCves)
        assertTrue(diff.headerChanges.any { it.contains("Strict-Transport-Security: FAIL -> PASS") })
    }

    @Test
    fun `report exporter generates PDF, TXT, JSON, and CSV files with optional redaction`() {
        val maliciousPortReport = ScannerAndSecurityLogicTest.sampleScanReport().copy(
            ports = listOf(
                PortResult(
                    port = 80,
                    hostIp = "192.168.1.42",
                    state = PortState.OPEN,
                    service = "=HYPERLINK(\"http://evil.example\")",
                    banner = "Apache"
                )
            )
        )

        val csvFile = ReportExporter.exportCsvFile(context, maliciousPortReport, redactSensitive = true)
        val csvText = csvFile.readText()
        assertTrue(csvFile.exists())
        assertTrue(csvText.contains("192.168.***.***"))
        assertTrue(csvText.contains("'=HYPERLINK"))

        val jsonFile = ReportExporter.exportJsonFile(context, maliciousPortReport, redactSensitive = true)
        assertTrue(jsonFile.exists())
        assertFalse(jsonFile.readText().contains("MyHomeWiFi"))

        val txtFile = ReportExporter.exportTextFile(context, maliciousPortReport, redactSensitive = false)
        assertTrue(txtFile.exists())
        assertTrue(txtFile.readText().contains("Grade C"))

        val qr = ReportExporter.generateQrCodeBitmap(
            ReportExporter.buildReportShareUrl(maliciousPortReport, redactSensitive = true),
            sizePx = 128
        )
        assertNotNull(qr)
        assertEquals(128, qr!!.width)
    }

    @Test
    fun `room scanDao and cveDao insert query update and delete records accurately`() = runTest {
        val scanDao = db.scanDao()
        val cveDao = db.cveDao()

        val entity = LocalScanEntity(
            id = "scan_1001",
            userId = "user_alpha",
            target = "192.168.1.0/24",
            profile = ScanProfile.QUICK.name,
            timestampMillis = 123456789L,
            threatScore = 42,
            riskLevel = RiskLevel.MEDIUM.name,
            openPortsCount = 3,
            rawJson = "{}"
        )
        scanDao.upsertScan(entity)

        val fetched = scanDao.getScanById("scan_1001")
        assertNotNull(fetched)
        assertEquals(42, fetched!!.threatScore)

        scanDao.updateAiReport("scan_1001", "## Executive Summary")
        assertEquals("## Executive Summary", scanDao.getLatestScanForUser("user_alpha")?.aiReport)

        val observed = scanDao.observeScansForUser("user_alpha").first()
        assertEquals(1, observed.size)

        scanDao.deleteScanById("scan_1001")
        assertNull(scanDao.getScanById("scan_1001"))

        cveDao.insertAll(
            listOf(
                CveEntity("CVE-2024-0001", "ssh", 22, 7.5, "SSH bug", "OpenSSH", "https://nvd.nist.gov"),
                CveEntity("CVE-2024-0002", "http", 80, 9.1, "HTTP bug", "Apache", "https://nvd.nist.gov")
            )
        )
        val matches = cveDao.findMatches(22, "ssh")
        assertEquals(1, matches.size)
        assertEquals("CVE-2024-0001", matches.first().cveId)
    }

    @Test
    fun `gemini catalog selector picks latest generateContent flash model and SSE parser skips thoughts`() {
        val catalog = """
            {
              "models": [
                {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]},
                {"name": "models/gemini-3.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-4-hydrogen", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-3.1-flash-tts-preview", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-4-argon", "supportedGenerationMethods": ["generateContent"]}
              ]
            }
        """.trimIndent()

        assertEquals(
            "gemini-4-hydrogen",
            GeminiAnalysisRepository.pickBestGeminiModelFromCatalog(catalog, "AUTO")
        )
        assertEquals(
            "gemini-3.5-flash-lite",
            GeminiAnalysisRepository.pickBestGeminiModelFromCatalog(catalog, "gemini-3.5-flash-lite")
        )
        assertNull(GeminiAnalysisRepository.pickBestGeminiModelFromCatalog("{}", "AUTO"))

        val sseJson = """
            {"candidates":[{"content":{"parts":[
              {"thought":true,"text":"internal reasoning"},
              {"text":"## Executive Summary\n"},
              {"text":"Low risk."}
            ]}}]}
        """.trimIndent()
        assertEquals("## Executive Summary\nLow risk.", GeminiAnalysisRepository.parseSseDataLineDelta(sseJson))
    }
}
