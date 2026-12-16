package com.example.ui

import android.content.Context
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.CveDao
import com.example.data.local.LocalScanEntity
import com.example.data.local.ScanDao
import com.example.data.remote.AiStreamChunk
import com.example.data.remote.ExternalIntelClient
import com.example.data.remote.FirestoreScanRepository
import com.example.data.remote.GeminiAnalysisRepository
import com.example.model.DiscoveredHost
import com.example.model.FirestoreScanRecord
import com.example.model.PortResult
import com.example.model.RiskLevel
import com.example.model.ScanDiffResult
import com.example.model.ScanJsonSerializer
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScannerSettings
import com.example.model.ScheduledAuditTelemetry
import com.example.model.ScheduledWorkStatusUi
import androidx.work.WorkManager
import kotlinx.coroutines.flow.flowOf
import com.example.scanner.NetworkScannerEngine
import com.example.scanner.ScanServiceCoordinator
import com.example.security.RootAccessManager
import com.example.security.RootProbeResult
import com.example.security.SecurePrefsManager
import com.example.widget.NetGuardWidgetProvider
import com.example.worker.ScheduledScanWorker
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

sealed interface ScanExecutionState {
    data object Idle : ScanExecutionState
    data class Scanning(
        val target: String,
        val profile: ScanProfile,
        val phaseLabel: String,
        val progress: Float,
        val discoveredPorts: List<PortResult>,
        val discoveredHosts: List<DiscoveredHost>
    ) : ScanExecutionState
    data class Completed(
        val report: ScanReport,
        val navigateToResults: Boolean = true
    ) : ScanExecutionState
    data class Error(val message: String) : ScanExecutionState
}

sealed interface AiReportUiState {
    data object Idle : AiReportUiState
    data object Loading : AiReportUiState
    data class Streaming(val markdown: String) : AiReportUiState
    data class Success(val markdown: String) : AiReportUiState
    data class Error(val message: String, val isAppCheckOrAuthFailure: Boolean = false) : AiReportUiState
}

sealed interface GeminiKeyVerificationState {
    data object Idle : GeminiKeyVerificationState
    data object Verifying : GeminiKeyVerificationState
    data class Verified(val resolvedModel: String) : GeminiKeyVerificationState
    data object Cleared : GeminiKeyVerificationState
    data class Failed(val message: String) : GeminiKeyVerificationState
}

data class ScanHistoryItem(
    val id: String,
    val target: String,
    val profile: String,
    val timestampMillis: Long,
    val threatScore: Int,
    val riskLevel: RiskLevel,
    val openPortsCount: Int,
    val summary: String,
    val rawJson: String,
    val aiReport: String?,
    val syncedToCloud: Boolean
)

sealed interface HistoryUiState {
    data object Loading : HistoryUiState
    data class Success(val items: List<ScanHistoryItem>, val cloudErrorBanner: String? = null) : HistoryUiState
    data class Error(val message: String) : HistoryUiState
}

sealed interface ScannerUiEvent {
    data object PortDiscoveredPing : ScannerUiEvent
    data object ScanStartedHaptic : ScannerUiEvent
    data object ScanCompletedHaptic : ScannerUiEvent
    data class ToastMessage(val text: String) : ScannerUiEvent
}

class MainViewModel(
    private val currentUserId: String,
    private val appContext: Context,
    private val scanDao: ScanDao,
    private val cveDao: CveDao,
    private val firestoreRepo: FirestoreScanRepository,
    private val geminiRepo: GeminiAnalysisRepository,
    private val scannerEngine: NetworkScannerEngine,
    private val intelClient: ExternalIntelClient,
    private val prefsManager: SecurePrefsManager,
    private val seeder: AssetCatalogSeeder
) : ViewModel() {

    private val _settings = MutableStateFlow(prefsManager.loadSettings(currentUserId))
    val settings: StateFlow<ScannerSettings> = _settings.asStateFlow()

    val scanState: StateFlow<ScanExecutionState> = ScanServiceCoordinator.scanState
    val lastPartialHosts: StateFlow<List<DiscoveredHost>> = ScanServiceCoordinator.lastKnownPartialHosts

    private val _activeReport = MutableStateFlow<ScanReport?>(null)
    val activeReport: StateFlow<ScanReport?> = _activeReport.asStateFlow()

    private val _aiState = MutableStateFlow<AiReportUiState>(AiReportUiState.Idle)
    val aiState: StateFlow<AiReportUiState> = _aiState.asStateFlow()

    private val _geminiKeyVerification = MutableStateFlow<GeminiKeyVerificationState>(GeminiKeyVerificationState.Idle)
    val geminiKeyVerification: StateFlow<GeminiKeyVerificationState> = _geminiKeyVerification.asStateFlow()

    private val _cveCount = MutableStateFlow(0)
    val cveCount: StateFlow<Int> = _cveCount.asStateFlow()

    private val _isSyncingCves = MutableStateFlow(false)
    val isSyncingCves: StateFlow<Boolean> = _isSyncingCves.asStateFlow()

    private val _rootProbe = MutableStateFlow<RootProbeResult?>(null)
    val rootProbe: StateFlow<RootProbeResult?> = _rootProbe.asStateFlow()

    private val _events = MutableSharedFlow<ScannerUiEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<ScannerUiEvent> = _events.asSharedFlow()

    private val _diffResult = MutableStateFlow<ScanDiffResult?>(null)
    val diffResult: StateFlow<ScanDiffResult?> = _diffResult.asStateFlow()

    private val _telemetryTick = MutableStateFlow(prefsManager.loadScheduledAuditTelemetry())

    val scheduledWorkStatus: StateFlow<ScheduledWorkStatusUi> = runCatching {
        combine(
            _settings,
            WorkManager.getInstance(appContext).getWorkInfosByTagFlow(ScheduledScanWorker.TAG_WORK_ROOT),
            _telemetryTick
        ) { cfg, infos, telemetry ->
            val (stateLabel, isRunning, nextRunMs) = ScheduledScanWorker.mapPrimaryWorkStateLabel(infos, cfg.scheduledScansEnabled)
            val attemptCount = infos.maxOfOrNull { it.runAttemptCount } ?: 0
            val freshTelemetry = prefsManager.loadScheduledAuditTelemetry().let {
                if (it.lastRunTimestampMillis >= telemetry.lastRunTimestampMillis) it else telemetry
            }
            ScheduledWorkStatusUi(
                enabled = cfg.scheduledScansEnabled,
                intervalHours = cfg.scheduledIntervalHours,
                workerStateLabel = stateLabel,
                isRunningNow = isRunning,
                nextRunMillis = nextRunMs,
                runAttemptCount = attemptCount,
                telemetry = freshTelemetry
            )
        }.catch { error ->
            if (error is CancellationException) throw error
            emit(
                ScheduledWorkStatusUi(
                    enabled = _settings.value.scheduledScansEnabled,
                    intervalHours = _settings.value.scheduledIntervalHours,
                    telemetry = prefsManager.loadScheduledAuditTelemetry()
                )
            )
        }
    }.getOrElse {
        flowOf(
            ScheduledWorkStatusUi(
                enabled = _settings.value.scheduledScansEnabled,
                intervalHours = _settings.value.scheduledIntervalHours,
                telemetry = prefsManager.loadScheduledAuditTelemetry()
            )
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000L),
        initialValue = ScheduledWorkStatusUi(
            enabled = _settings.value.scheduledScansEnabled,
            intervalHours = _settings.value.scheduledIntervalHours,
            workerStateLabel = if (_settings.value.scheduledScansEnabled) "ARMED" else "DISABLED",
            telemetry = prefsManager.loadScheduledAuditTelemetry()
        )
    )

    private var activeAiJob: Job? = null
    private var lastHandledCompletedId: String? = null

    init {
        viewModelScope.launch {
            runCatching {
                seeder.ensureCveSeeded()
                _cveCount.value = cveDao.count()
                if (_activeReport.value == null) {
                    val cached = scanDao.getLatestScanForUser(currentUserId)
                    if (cached != null) {
                        val parsed = ScanJsonSerializer.deserializeFull(cached.rawJson, cached.id)
                        if (parsed != null && _activeReport.value == null) {
                            val hydrated = parsed.copy(
                                localId = cached.id,
                                aiReport = cached.aiReport ?: parsed.aiReport
                            )
                            _activeReport.value = hydrated
                            if (!hydrated.aiReport.isNullOrBlank() && _aiState.value is AiReportUiState.Idle) {
                                _aiState.value = AiReportUiState.Success(hydrated.aiReport)
                            }
                        }
                    }
                }
            }
        }
        viewModelScope.launch {
            ScanServiceCoordinator.latestCompletedReport.collect { pair ->
                if (pair != null) {
                    val (report, navigateToResults) = pair
                    if (report.localId != lastHandledCompletedId) {
                        lastHandledCompletedId = report.localId
                        _activeReport.value = report
                        if (navigateToResults && _settings.value.autoRunAi && report.aiReport.isNullOrBlank()) {
                            generateAiReport(report)
                        } else if (!report.aiReport.isNullOrBlank()) {
                            _aiState.value = AiReportUiState.Success(report.aiReport)
                        } else {
                            _aiState.value = AiReportUiState.Idle
                        }
                    }
                }
            }
        }
        viewModelScope.launch {
            ScanServiceCoordinator.serviceEvents.collect { evt ->
                _events.emit(evt)
            }
        }
        viewModelScope.launch {
            if (_settings.value.useRootMode) {
                _rootProbe.value = RootAccessManager.probeRootAccess()
            }
            ScheduledScanWorker.syncSchedule(appContext, _settings.value)
        }
    }

    private val cloudScansFlow = firestoreRepo.observeScans(currentUserId)
        .catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
                .filterIsInstance<FirebaseFirestoreException>()
                .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            Log.w(TAG, "Cloud scan stream fallback to local Room cache", firestoreError ?: error)
            emit(emptyList<FirestoreScanRecord>())
        }

    val historyState: StateFlow<HistoryUiState> = combine(
        scanDao.observeScansForUser(currentUserId),
        cloudScansFlow
    ) { localList, cloudList ->
        val merged = linkedMapOf<String, ScanHistoryItem>()

        cloudList.forEach { rec ->
            val ts = rec.createdAt?.toDate()?.time ?: System.currentTimeMillis()
            merged[rec.id] = ScanHistoryItem(
                id = rec.id,
                target = rec.target,
                profile = rec.profile,
                timestampMillis = ts,
                threatScore = rec.threatScore.toInt().coerceIn(0, 100),
                riskLevel = RiskLevel.safeParse(rec.riskLevel),
                openPortsCount = rec.openPortsCount.toInt(),
                summary = rec.summary,
                rawJson = rec.rawJson,
                aiReport = rec.aiReport,
                syncedToCloud = true
            )
        }

        localList.forEach { loc ->
            val existing = merged[loc.id]
            if (existing == null) {
                merged[loc.id] = ScanHistoryItem(
                    id = loc.id,
                    target = loc.target,
                    profile = loc.profile,
                    timestampMillis = loc.timestampMillis,
                    threatScore = loc.threatScore,
                    riskLevel = RiskLevel.safeParse(loc.riskLevel),
                    openPortsCount = loc.openPortsCount,
                    summary = loc.rawJson.let {
                        ScanJsonSerializer.deserializeFull(it, loc.id)?.summary ?: "${loc.openPortsCount} open ports"
                    },
                    rawJson = loc.rawJson,
                    aiReport = loc.aiReport,
                    syncedToCloud = false
                )
            } else if (existing.aiReport.isNullOrBlank() && !loc.aiReport.isNullOrBlank()) {
                merged[loc.id] = existing.copy(aiReport = loc.aiReport)
            }
        }

        HistoryUiState.Success(
            items = merged.values.sortedByDescending { it.timestampMillis }
        ) as HistoryUiState
    }.catch { error ->
        if (error is CancellationException) throw error
        emit(HistoryUiState.Error(error.localizedMessage ?: "Failed to load scan history"))
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000L),
        initialValue = HistoryUiState.Loading
    )

    fun startScan(target: String, profile: ScanProfile, navigateToResults: Boolean = true) {
        val cleanTarget = target.trim().ifBlank { _settings.value.lastTarget }
        val updatedSettings = _settings.value.copy(lastTarget = cleanTarget)
        _settings.value = updatedSettings
        prefsManager.saveSettings(updatedSettings, currentUserId)

        activeAiJob?.cancel()
        ScanServiceCoordinator.startForegroundScan(
            context = appContext,
            target = cleanTarget,
            profile = profile,
            userId = currentUserId,
            navigateToResults = navigateToResults
        )
    }

    fun refreshRouterAndDevices() {
        ScanServiceCoordinator.startForegroundLanRefresh(
            context = appContext,
            userId = currentUserId
        )
    }

    fun setRootModeEnabled(enabled: Boolean) {
        viewModelScope.launch {
            if (enabled) {
                val probe = RootAccessManager.probeRootAccess()
                _rootProbe.value = probe
                val updated = _settings.value.copy(useRootMode = probe.rootGranted)
                _settings.value = updated
                prefsManager.saveSettings(updated, currentUserId)
                val msg = if (probe.rootGranted) {
                    "Root Superuser Mode enabled (${probe.uidOutput})."
                } else {
                    probe.note
                }
                _events.emit(ScannerUiEvent.ToastMessage(msg))
            } else {
                val updated = _settings.value.copy(useRootMode = false)
                _settings.value = updated
                prefsManager.saveSettings(updated, currentUserId)
                _events.emit(ScannerUiEvent.ToastMessage("Switched to standard non-root mode."))
            }
        }
    }

    fun stopScan() {
        ScanServiceCoordinator.stopScan(appContext)
    }

    fun resetScanExecutionState() {
        ScanServiceCoordinator.resetExecutionState()
    }

    fun openHistoryReport(item: ScanHistoryItem) {
        val parsed = ScanJsonSerializer.deserializeFull(item.rawJson, item.id)
        if (parsed != null) {
            val report = parsed.copy(
                localId = item.id,
                cloudId = item.id,
                aiReport = item.aiReport ?: parsed.aiReport
            )
            _activeReport.value = report
            val existingAi = report.aiReport
            if (!existingAi.isNullOrBlank()) {
                _aiState.value = AiReportUiState.Success(existingAi)
            } else {
                generateAiReport(report)
            }
        } else {
            _events.tryEmit(ScannerUiEvent.ToastMessage("Unable to parse stored scan payload."))
        }
    }

    fun generateAiReport(report: ScanReport, angleInstruction: String? = null) {
        activeAiJob?.cancel()
        val currentSettings = _settings.value
        activeAiJob = viewModelScope.launch {
            _aiState.value = AiReportUiState.Loading
            geminiRepo.streamVulnerabilityReport(
                report = report,
                angleInstruction = angleInstruction,
                userApiKey = currentSettings.userGeminiApiKey,
                preferredModel = currentSettings.userGeminiModel
            ).collect { chunk ->
                when (chunk) {
                    is AiStreamChunk.Streaming -> {
                        _aiState.value = AiReportUiState.Streaming(chunk.accumulatedMarkdown)
                    }
                    is AiStreamChunk.Complete -> {
                        _aiState.value = AiReportUiState.Success(chunk.markdown)
                        val updated = report.copy(aiReport = chunk.markdown)
                        if (_activeReport.value?.localId == report.localId || _activeReport.value?.cloudId == report.cloudId) {
                            _activeReport.value = updated
                        }
                        val docId = report.cloudId ?: report.localId
                        runCatching { scanDao.updateAiReport(docId, chunk.markdown) }
                        firestoreRepo.updateAiReport(docId, chunk.markdown)
                    }
                    is AiStreamChunk.Error -> {
                        _aiState.value = AiReportUiState.Error(
                            message = chunk.message,
                            isAppCheckOrAuthFailure = chunk.isAppCheckOrAuthFailure
                        )
                    }
                }
            }
        }
    }

    fun verifyAndSaveGeminiKey(rawApiKey: String, preferredModel: String) {
        val cleanKey = rawApiKey.trim()
        val cleanModel = preferredModel.trim().ifBlank { "AUTO" }
        val updated = _settings.value.copy(
            userGeminiApiKey = cleanKey,
            userGeminiModel = cleanModel
        )
        _settings.value = updated
        prefsManager.saveSettings(updated, currentUserId)

        if (cleanKey.isBlank()) {
            _geminiKeyVerification.value = GeminiKeyVerificationState.Cleared
            _events.tryEmit(ScannerUiEvent.ToastMessage("Personal Gemini key cleared. Using built-in Firebase AI Logic."))
            return
        }

        viewModelScope.launch {
            _geminiKeyVerification.value = GeminiKeyVerificationState.Verifying
            geminiRepo.verifyPersonalGeminiKey(cleanKey, cleanModel)
                .onSuccess { resolvedModel ->
                    _geminiKeyVerification.value = GeminiKeyVerificationState.Verified(resolvedModel)
                    _events.tryEmit(ScannerUiEvent.ToastMessage("Personal Gemini key verified ($resolvedModel)."))
                }
                .onFailure { err ->
                    val msg = err.localizedMessage ?: "Could not verify Gemini key."
                    _geminiKeyVerification.value = GeminiKeyVerificationState.Failed(msg)
                    _events.tryEmit(ScannerUiEvent.ToastMessage("Key saved locally, verification failed: $msg"))
                }
        }
    }

    fun deleteHistoryItem(item: ScanHistoryItem) {
        viewModelScope.launch {
            runCatching { scanDao.deleteScanById(item.id) }
            firestoreRepo.deleteScan(item.id)
                .onFailure {
                    _events.tryEmit(ScannerUiEvent.ToastMessage("Removed locally; cloud sync pending."))
                }
        }
    }

    fun compareHistoryItems(first: ScanHistoryItem, second: ScanHistoryItem) {
        val r1 = ScanJsonSerializer.deserializeFull(first.rawJson, first.id)
        val r2 = ScanJsonSerializer.deserializeFull(second.rawJson, second.id)
        if (r1 != null && r2 != null) {
            _diffResult.value = ScanJsonSerializer.compareScans(r1, r2)
        } else {
            _events.tryEmit(ScannerUiEvent.ToastMessage("Could not parse scan snapshots for comparison."))
        }
    }

    fun clearDiff() {
        _diffResult.value = null
    }

    fun updateSettings(newSettings: ScannerSettings) {
        val previous = _settings.value
        _settings.value = newSettings
        prefsManager.saveSettings(newSettings, currentUserId)
        val scheduleChanged = previous.scheduledScansEnabled != newSettings.scheduledScansEnabled ||
            previous.scheduledIntervalHours != newSettings.scheduledIntervalHours ||
            previous.scheduledProfile != newSettings.scheduledProfile ||
            previous.scheduledWifiOnly != newSettings.scheduledWifiOnly ||
            previous.scheduledBatteryNotLow != newSettings.scheduledBatteryNotLow ||
            previous.scheduledRequiresCharging != newSettings.scheduledRequiresCharging ||
            previous.scheduledAlertOnNewDevice != newSettings.scheduledAlertOnNewDevice ||
            previous.lastTarget != newSettings.lastTarget
        if (scheduleChanged) {
            ScheduledScanWorker.schedulePeriodic(appContext, newSettings)
        }
    }

    fun runScheduledAuditNow() {
        val current = _settings.value
        runCatching {
            ScheduledScanWorker.triggerOneTimeQuickScan(appContext, current)
            _telemetryTick.value = prefsManager.loadScheduledAuditTelemetry()
            _events.tryEmit(
                ScannerUiEvent.ToastMessage(
                    "Background watchdog queued (${current.scheduledProfile.label} on ${current.lastTarget.ifBlank { "192.168.1.1" }})"
                )
            )
        }.onFailure { err ->
            _events.tryEmit(
                ScannerUiEvent.ToastMessage("Failed to queue WorkManager audit: ${err.localizedMessage ?: "error"}")
            )
        }
    }

    fun syncCveDatabase() {
        if (_isSyncingCves.value) return
        viewModelScope.launch {
            _isSyncingCves.value = true
            intelClient.fetchCisaKevUpdates()
                .onSuccess { newEntries ->
                    cveDao.insertAll(newEntries)
                    _cveCount.value = cveDao.count()
                    _events.tryEmit(ScannerUiEvent.ToastMessage("Synced ${newEntries.size} KEV entries (${_cveCount.value} total CVEs)."))
                }
                .onFailure { err ->
                    _events.tryEmit(ScannerUiEvent.ToastMessage("CVE sync failed: ${err.localizedMessage ?: "Network error"}"))
                }
            _isSyncingCves.value = false
        }
    }

    companion object {
        private const val TAG = "NetGuardMainVM"
    }
}
