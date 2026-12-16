package com.example

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeLeft
import com.example.model.AppLanguage
import com.example.model.RiskLevel
import com.example.model.ScanProfile
import com.example.model.ScannerSettings
import com.example.model.ScheduledAuditTelemetry
import com.example.model.ScheduledWorkStatusUi
import com.example.security.IntegrityReport
import com.example.ui.AiReportUiState
import com.example.ui.HistoryUiState
import com.example.ui.ScanExecutionState
import com.example.ui.ScanHistoryItem
import com.example.ui.screens.AiAnalysisTab
import com.example.ui.screens.ExportTab
import com.example.ui.screens.HistoryScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.ResultsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.stringsFor
import com.example.ui.theme.NetGuardProTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NetGuardRobolectricUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `home screen validates bad target before invoking scan callback`() {
        var scanStarted = false
        var scannedTarget = ""

        composeRule.setContent {
            NetGuardProTheme {
                HomeScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    initialTarget = "192.168.1.1",
                    scanState = ScanExecutionState.Idle,
                    lastReport = null,
                    integrityReport = IntegrityReport(isRooted = false, indicators = emptyList()),
                    onStartScan = { target, _ ->
                        scanStarted = true
                        scannedTarget = target
                    },
                    onStopScan = {},
                    onViewResults = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("target_input").performScrollTo().performTextReplacement("192.168.1.0/99")
        composeRule.onNodeWithTag("scan_profile_dropdown").performScrollTo()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("target_input_error", useUnmergedTree = true).assertIsDisplayed()

        composeRule.onNodeWithTag("start_scan_button").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertFalse(scanStarted)

        composeRule.onNodeWithTag("target_input").performScrollTo().performTextReplacement("192.168.1.0/24")
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("start_scan_button").performScrollTo().performClick()
        composeRule.waitForIdle()

        assertTrue(scanStarted)
        assertEquals("192.168.1.0/24", scannedTarget)
    }

    @Test
    fun `history screen filters items by search query and risk chip and requires delete confirmation`() {
        val deletedIds = mutableListOf<String>()
        val items = listOf(
            ScanHistoryItem(
                id = "scan-1",
                target = "192.168.1.10",
                profile = ScanProfile.QUICK.name,
                timestampMillis = 1_760_000_000_000L,
                threatScore = 88,
                riskLevel = RiskLevel.CRITICAL,
                openPortsCount = 5,
                summary = "SMBv1 exposed",
                rawJson = "{}",
                aiReport = null,
                syncedToCloud = true
            ),
            ScanHistoryItem(
                id = "scan-2",
                target = "10.0.0.5",
                profile = ScanProfile.STANDARD.name,
                timestampMillis = 1_760_000_050_000L,
                threatScore = 15,
                riskLevel = RiskLevel.LOW,
                openPortsCount = 1,
                summary = "Clean host",
                rawJson = "{}",
                aiReport = null,
                syncedToCloud = false
            )
        )

        composeRule.setContent {
            NetGuardProTheme {
                HistoryScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    historyState = HistoryUiState.Success(items),
                    diffResult = null,
                    onSelectScan = {},
                    onDeleteScan = { deletedIds += it.id },
                    onCompareScans = { _, _ -> },
                    onClearDiff = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("history_item_scan-1").assertIsDisplayed()
        composeRule.onNodeWithTag("history_item_scan-2").assertIsDisplayed()

        composeRule.onNodeWithTag("history_filter_HIGH_CRIT").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("history_item_scan-1").assertIsDisplayed()
        composeRule.onNodeWithTag("history_item_scan-2").assertDoesNotExist()

        composeRule.onNodeWithTag("history_filter_ALL").performClick()
        composeRule.onNodeWithTag("history_search_input").performTextReplacement("Clean")
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("history_item_scan-2").assertIsDisplayed()
        composeRule.onNodeWithTag("history_item_scan-1").assertDoesNotExist()

        composeRule.onNodeWithTag("history_item_scan-2").performTouchInput { swipeLeft() }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("delete_confirm_dialog").assertIsDisplayed()
        assertTrue(deletedIds.isEmpty())

        composeRule.onNodeWithTag("confirm_delete_scan_button").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("scan-2"), deletedIds)
    }

    @Test
    fun `results screen displays computed security grade badge in overview tab`() {
        val report = ScannerAndSecurityLogicTest.sampleScanReport().copy(threatScore = 15, riskLevel = RiskLevel.LOW)

        composeRule.setContent {
            NetGuardProTheme {
                ResultsScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    report = report,
                    aiState = AiReportUiState.Idle,
                    onRegenerateAi = {},
                    onBack = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("security_grade_badge").assertIsDisplayed()
        composeRule.onNodeWithText("Grade A").assertIsDisplayed()
    }

    @Test
    fun `export tab masks QR share URI when privacy-redacted export switch is toggled`() {
        val report = ScannerAndSecurityLogicTest.sampleScanReport()

        composeRule.setContent {
            NetGuardProTheme {
                ExportTab(report = report)
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Report QR Code (Offline Summary)")
            .performScrollTo()
            .assertIsDisplayed()
        composeRule.onNodeWithText("netguardpro://report/cloud-9999?target=192.168.1.42&score=45&grade=C")
            .performScrollTo()
            .assertIsDisplayed()

        composeRule.onNodeWithTag("redact_export_switch").performScrollTo().performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("netguardpro://report/cloud-9999?target=192.168.***.***&score=45&grade=C")
            .performScrollTo()
            .assertIsDisplayed()
    }

    @Test
    fun `settings screen shows dynamic version name and applies port presets`() {
        var latestSettings = ScannerSettings(customPorts = listOf(80))

        composeRule.setContent {
            val state = androidx.compose.runtime.remember {
                androidx.compose.runtime.mutableStateOf(latestSettings)
            }
            NetGuardProTheme {
                SettingsScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    settings = state.value,
                    userEmail = "analyst@example.com",
                    cveCount = 120,
                    isSyncingCves = false,
                    onUpdateSettings = {
                        latestSettings = it
                        state.value = it
                    },
                    onSyncCveFeed = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Scanner Modules").performScrollTo()
        composeRule.onNodeWithTag("port_preset_db").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertTrue(3306 in latestSettings.customPorts)
        assertTrue(5432 in latestSettings.customPorts)

        composeRule.onNodeWithText("NetGuard Pro v${BuildConfig.VERSION_NAME}", substring = false)
            .performScrollTo()
            .assertIsDisplayed()
    }

    @Test
    fun `home dashboard renders executive hero, KPI cards, sparkline, and triggers watchdog actions`() {
        var runWatchdogClicked = false
        var tuneWatchdogClicked = false
        val report = ScannerAndSecurityLogicTest.sampleScanReport().copy(threatScore = 24, riskLevel = RiskLevel.LOW)
        val history = listOf(
            ScanHistoryItem(
                id = "h1",
                target = "192.168.1.1",
                profile = "Quick",
                timestampMillis = 1_760_000_000_000L,
                threatScore = 38,
                riskLevel = RiskLevel.MEDIUM,
                openPortsCount = 3,
                summary = "Older scan",
                rawJson = "{}",
                aiReport = null,
                syncedToCloud = true
            ),
            ScanHistoryItem(
                id = "h2",
                target = "192.168.1.1",
                profile = "Standard",
                timestampMillis = 1_760_010_000_000L,
                threatScore = 24,
                riskLevel = RiskLevel.LOW,
                openPortsCount = 1,
                summary = "Newer scan",
                rawJson = "{}",
                aiReport = null,
                syncedToCloud = true
            )
        )
        val workStatus = ScheduledWorkStatusUi(
            enabled = true,
            intervalHours = 12,
            workerStateLabel = "ARMED",
            isRunningNow = false,
            telemetry = ScheduledAuditTelemetry(
                lastRunTimestampMillis = 1_760_010_000_000L,
                lastStatus = "COMPLETED"
            )
        )

        composeRule.setContent {
            NetGuardProTheme {
                HomeScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    initialTarget = "192.168.1.1",
                    scanState = ScanExecutionState.Idle,
                    lastReport = report,
                    integrityReport = IntegrityReport(isRooted = false, indicators = emptyList()),
                    historyItems = history,
                    workStatus = workStatus,
                    onRunWatchdogNow = { runWatchdogClicked = true },
                    onOpenWatchdogSettings = { tuneWatchdogClicked = true },
                    onStartScan = { _, _ -> },
                    onStopScan = {},
                    onViewResults = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("executive_hero_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("kpi_threat_score_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("kpi_lan_nodes_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("kpi_exposure_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("dashboard_watchdog_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("risk_trend_sparkline_card").performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag("dashboard_run_watchdog_button").performScrollTo().performClick()
        composeRule.onNodeWithTag("dashboard_tune_watchdog_button").performScrollTo().performClick()
        composeRule.waitForIdle()

        assertTrue(runWatchdogClicked)
        assertTrue(tuneWatchdogClicked)
    }

    @Test
    fun `settings screen configures WorkManager watchdog intervals, profile, constraints, and triggers audit`() {
        var updated = ScannerSettings(scheduledScansEnabled = false)
        var manualRunTriggered = false

        composeRule.setContent {
            val state = androidx.compose.runtime.remember {
                androidx.compose.runtime.mutableStateOf(updated)
            }
            NetGuardProTheme {
                SettingsScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    settings = state.value,
                    userEmail = "analyst@example.com",
                    cveCount = 120,
                    isSyncingCves = false,
                    workStatus = ScheduledWorkStatusUi(
                        enabled = state.value.scheduledScansEnabled,
                        intervalHours = state.value.scheduledIntervalHours,
                        workerStateLabel = if (state.value.scheduledScansEnabled) "ARMED" else "DISABLED"
                    ),
                    onUpdateSettings = {
                        updated = it
                        state.value = it
                    },
                    onSyncCveFeed = {},
                    onRunScheduledAuditNow = { manualRunTriggered = true }
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("scheduled_scans_switch").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertTrue(updated.scheduledScansEnabled)

        composeRule.onNodeWithTag("run_watchdog_now_button").performScrollTo()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("schedule_interval_6h").performClick()
        composeRule.waitForIdle()
        assertEquals(6, updated.scheduledIntervalHours)

        composeRule.onNodeWithTag("schedule_profile_ROUTER").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(ScanProfile.ROUTER, updated.scheduledProfile)

        composeRule.onNodeWithTag("schedule_charging_switch").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertTrue(updated.scheduledRequiresCharging)

        composeRule.onNodeWithTag("run_watchdog_now_button").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertTrue(manualRunTriggered)
    }

    @Test
    fun `settings screen saves and clears personal user Gemini API key and model`() {
        var latestSettings = ScannerSettings()

        composeRule.setContent {
            val state = androidx.compose.runtime.remember {
                androidx.compose.runtime.mutableStateOf(latestSettings)
            }
            NetGuardProTheme {
                SettingsScreen(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    settings = state.value,
                    userEmail = "user@example.com",
                    cveCount = 50,
                    isSyncingCves = false,
                    onUpdateSettings = {
                        latestSettings = it
                        state.value = it
                    },
                    onSyncCveFeed = {},
                    onSaveAndVerifyGeminiKey = { key, model ->
                        val next = state.value.copy(userGeminiApiKey = key, userGeminiModel = model)
                        latestSettings = next
                        state.value = next
                    }
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("gemini_api_key_input").performScrollTo()
            .performTextReplacement("AIzaPersonalUserKeyExample987654321")
        composeRule.onNodeWithTag("gemini_model_input").performScrollTo()
            .performTextReplacement("gemini-3.5-flash-lite")
        composeRule.onNodeWithTag("save_gemini_key_button").performScrollTo().performClick()
        composeRule.waitForIdle()

        assertEquals("AIzaPersonalUserKeyExample987654321", latestSettings.userGeminiApiKey)
        assertEquals("gemini-3.5-flash-lite", latestSettings.userGeminiModel)
        composeRule.onNodeWithTag("gemini_engine_mode_badge").assertTextContains("PERSONAL GEMINI KEY", substring = true)

        composeRule.onNodeWithTag("clear_gemini_key_button").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals("", latestSettings.userGeminiApiKey)
        assertEquals("AUTO", latestSettings.userGeminiModel)
    }

    @Test
    fun `ai analysis tab displays engine indicator and navigates to configure personal Gemini key on error`() {
        var configureClicked = false
        val report = ScannerAndSecurityLogicTest.sampleScanReport()

        composeRule.setContent {
            NetGuardProTheme {
                AiAnalysisTab(
                    strings = stringsFor(AppLanguage.ENGLISH),
                    report = report,
                    aiState = AiReportUiState.Error("HTTP 403 App Check attestation error", isAppCheckOrAuthFailure = true),
                    onRegenerate = {},
                    usingPersonalGeminiKey = false,
                    onConfigureAiKey = { configureClicked = true }
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("ai_engine_indicator").assertTextContains("Built-in Firebase AI", substring = true)
        composeRule.onNodeWithTag("configure_gemini_key_button").performClick()
        composeRule.waitForIdle()
        assertTrue(configureClicked)
    }
}
