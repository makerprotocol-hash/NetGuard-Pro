package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.WorkManagerTestInitHelper
import com.example.model.ConnectedDeviceDetail
import com.example.model.CveMatch
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.ScanProfile
import com.example.model.ScannerSettings
import com.example.model.ScheduledAuditTelemetry
import com.example.security.SecurePrefsManager
import com.example.worker.AuditDriftAnalyzer
import com.example.worker.ScheduledScanWorker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class WorkManagerSchedulerTest {

    private lateinit var context: Context

    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        val config = Configuration.Builder()
            .setExecutor(SynchronousExecutor())
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    @Test
    fun `schedulePeriodic enqueues unique periodic work with constraints and updates interval cleanly`() {
        val wm = WorkManager.getInstance(context)
        val settings = ScannerSettings(
            lastTarget = "192.168.1.0/24",
            scheduledScansEnabled = true,
            scheduledIntervalHours = 6,
            scheduledProfile = ScanProfile.ROUTER,
            scheduledWifiOnly = true,
            scheduledBatteryNotLow = true,
            scheduledRequiresCharging = false,
            scheduledAlertOnNewDevice = true
        )

        ScheduledScanWorker.schedulePeriodic(context, settings)

        val infos = wm.getWorkInfosForUniqueWork(ScheduledScanWorker.WORK_NAME).get()
        assertEquals(1, infos.size)
        val info = infos.first()
        assertEquals(WorkInfo.State.ENQUEUED, info.state)
        assertTrue(ScheduledScanWorker.TAG_WORK_ROOT in info.tags)
        assertTrue(ScheduledScanWorker.TAG_RECURRING_AUDIT in info.tags)
        assertEquals(NetworkType.UNMETERED, info.constraints.requiredNetworkType)
        assertTrue(info.constraints.requiresBatteryNotLow())
        assertFalse(info.constraints.requiresCharging())

        // Update policy to require charging and allow any connected network
        ScheduledScanWorker.schedulePeriodic(
            context,
            settings.copy(
                scheduledIntervalHours = 12,
                scheduledWifiOnly = false,
                scheduledRequiresCharging = true
            )
        )
        val updatedInfos = wm.getWorkInfosForUniqueWork(ScheduledScanWorker.WORK_NAME).get()
        assertEquals(1, updatedInfos.size)
        val updated = updatedInfos.first()
        assertEquals(NetworkType.CONNECTED, updated.constraints.requiredNetworkType)
        assertTrue(updated.constraints.requiresCharging())
    }

    @Test
    fun `disabling scheduled audits cancels unique WorkManager periodic request`() {
        val wm = WorkManager.getInstance(context)
        val enabled = ScannerSettings(scheduledScansEnabled = true, scheduledIntervalHours = 24)
        ScheduledScanWorker.schedulePeriodic(context, enabled)
        assertEquals(
            WorkInfo.State.ENQUEUED,
            wm.getWorkInfosForUniqueWork(ScheduledScanWorker.WORK_NAME).get().first().state
        )

        ScheduledScanWorker.schedulePeriodic(context, enabled.copy(scheduledScansEnabled = false))
        val cancelledInfos = wm.getWorkInfosForUniqueWork(ScheduledScanWorker.WORK_NAME).get()
        assertTrue(cancelledInfos.isEmpty() || cancelledInfos.all { it.state == WorkInfo.State.CANCELLED })
    }

    @Test
    fun `triggerOneTimeQuickScan enqueues manual watchdog audit with input data`() {
        val wm = WorkManager.getInstance(context)
        val settings = ScannerSettings(
            lastTarget = "10.0.0.1",
            scheduledProfile = ScanProfile.IOT_DEVICE,
            scheduledAlertOnNewDevice = true
        )

        ScheduledScanWorker.triggerOneTimeQuickScan(context, settings)

        val manualInfos = wm.getWorkInfosForUniqueWork(ScheduledScanWorker.WORK_NAME_MANUAL).get()
        assertEquals(1, manualInfos.size)
        val workInfo = manualInfos.first()
        assertEquals(WorkInfo.State.ENQUEUED, workInfo.state)
        assertTrue(ScheduledScanWorker.TAG_ONE_TIME_AUDIT in workInfo.tags)
        assertEquals(NetworkType.CONNECTED, workInfo.constraints.requiredNetworkType)

        val requestData = ScheduledScanWorker.buildInputData(settings, "manual")
        assertEquals("10.0.0.1", requestData.getString(ScheduledScanWorker.KEY_TARGET))
        assertEquals(ScanProfile.IOT_DEVICE.name, requestData.getString(ScheduledScanWorker.KEY_PROFILE))
        assertEquals("manual", requestData.getString(ScheduledScanWorker.KEY_TRIGGER_SOURCE))
    }

    @Test
    fun `AuditDriftAnalyzer detects rogue devices, newly opened ports, and score deltas`() {
        val base = ScannerAndSecurityLogicTest.sampleScanReport().copy(threatScore = 25)
        val rogueDevice = ConnectedDeviceDetail(
            ip = "192.168.1.199",
            mac = "DE:AD:BE:EF:00:99",
            deviceName = "Unknown ESP32",
            vendor = "Espressif",
            deviceType = "IoT",
            osGuess = "RTOS",
            reachableVia = "ARP",
            firstSeenMillis = 1_760_000_100_000L,
            lastSeenMillis = 1_760_000_100_000L,
            rttMs = 4L,
            estimatedDistanceMeters = 3.0,
            distanceSource = "LAN",
            connectionEatLevel = "Low",
            connectionEatScore = 10,
            estimatedActivityNote = "Port 23 open"
        )
        val current = base.copy(
            threatScore = 52,
            riskLevel = RiskLevel.MEDIUM,
            ports = base.ports + PortResult(
                port = 23,
                hostIp = "192.168.1.42",
                state = PortState.OPEN,
                service = "telnet",
                cveMatches = listOf(
                    CveMatch("CVE-2026-1001", 8.1, "telnet", 23, "Plaintext admin", "All", "https://nvd.nist.gov")
                )
            ),
            connectedDevices = base.connectedDevices + rogueDevice
        )

        val firstBaseline = AuditDriftAnalyzer.compareWithPrevious(null, base)
        assertFalse(firstBaseline.hasBaseline)
        assertFalse(firstBaseline.shouldNotify(alertOnNewDevice = true))

        val highInitial = AuditDriftAnalyzer.compareWithPrevious(null, base.copy(threatScore = 72))
        assertTrue(highInitial.shouldNotify(alertOnNewDevice = false))

        val drift = AuditDriftAnalyzer.compareWithPrevious(base, current)
        assertTrue(drift.hasBaseline)
        assertEquals(27, drift.scoreDelta)
        assertEquals(listOf(23), drift.newlyOpenedPorts)
        assertEquals(1, drift.newDevices.size)
        assertEquals("DE:AD:BE:EF:00:99", drift.newDevices.first().mac)
        assertEquals(listOf("CVE-2026-1001"), drift.newCves)
        assertTrue(drift.shouldNotify(alertOnNewDevice = true))
    }

    @Test
    fun `SecurePrefsManager persists WorkManager constraint flags and ScheduledAuditTelemetry`() {
        val prefs = SecurePrefsManager(context)
        val input = ScannerSettings(
            scheduledScansEnabled = true,
            scheduledIntervalHours = 6,
            scheduledProfile = ScanProfile.IOT_DEVICE,
            scheduledWifiOnly = false,
            scheduledBatteryNotLow = false,
            scheduledRequiresCharging = true,
            scheduledAlertOnNewDevice = false
        )
        prefs.saveSettings(input)

        val loaded = prefs.loadSettings()
        assertTrue(loaded.scheduledScansEnabled)
        assertEquals(6, loaded.scheduledIntervalHours)
        assertEquals(ScanProfile.IOT_DEVICE, loaded.scheduledProfile)
        assertFalse(loaded.scheduledWifiOnly)
        assertFalse(loaded.scheduledBatteryNotLow)
        assertTrue(loaded.scheduledRequiresCharging)
        assertFalse(loaded.scheduledAlertOnNewDevice)

        val telemetry = ScheduledAuditTelemetry(
            lastRunTimestampMillis = 1_760_005_000_000L,
            lastTarget = "192.168.1.0/24",
            lastProfile = "Router",
            lastStatus = "COMPLETED",
            lastThreatScore = 34,
            scoreDelta = 6,
            newDeviceCount = 2,
            newOpenPortsCount = 1,
            triggerSource = "periodic"
        )
        prefs.saveScheduledAuditTelemetry(telemetry)
        assertEquals(telemetry, prefs.loadScheduledAuditTelemetry())
    }
}
