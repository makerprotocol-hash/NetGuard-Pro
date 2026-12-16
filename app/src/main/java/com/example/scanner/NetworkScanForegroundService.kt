package com.example.scanner

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.LocalScanEntity
import com.example.data.local.NetGuardDatabase
import com.example.data.remote.ExternalIntelClient
import com.example.data.remote.FirestoreScanRepository
import com.example.model.DiscoveredHost
import com.example.model.PortResult
import com.example.model.ScanJsonSerializer
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.security.SecurePrefsManager
import com.example.ui.ScanExecutionState
import com.example.ui.ScannerUiEvent
import com.example.widget.NetGuardWidgetProvider
import com.example.worker.ScheduledScanWorker
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

object ScanServiceCoordinator {
    private const val TAG = "NetGuardScanCoord"

    private val coordinatorScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var inProcessFallbackJob: Job? = null

    private val _scanState = MutableStateFlow<ScanExecutionState>(ScanExecutionState.Idle)
    val scanState: StateFlow<ScanExecutionState> = _scanState.asStateFlow()

    private val _latestCompletedReport = MutableStateFlow<Pair<ScanReport, Boolean>?>(null)
    val latestCompletedReport: StateFlow<Pair<ScanReport, Boolean>?> = _latestCompletedReport.asStateFlow()

    private val _lastKnownPartialHosts = MutableStateFlow<List<DiscoveredHost>>(emptyList())
    val lastKnownPartialHosts: StateFlow<List<DiscoveredHost>> = _lastKnownPartialHosts.asStateFlow()

    private val _serviceEvents = MutableSharedFlow<ScannerUiEvent>(extraBufferCapacity = 32)
    val serviceEvents: SharedFlow<ScannerUiEvent> = _serviceEvents.asSharedFlow()

    internal fun updateScanState(state: ScanExecutionState) {
        if (state is ScanExecutionState.Scanning && state.discoveredHosts.isNotEmpty()) {
            _lastKnownPartialHosts.value = state.discoveredHosts
        }
        _scanState.value = state
    }

    internal fun publishCompleted(report: ScanReport, navigateToResults: Boolean) {
        if (report.discoveredHosts.isNotEmpty()) {
            _lastKnownPartialHosts.value = report.discoveredHosts
        }
        _latestCompletedReport.value = report to navigateToResults
        _scanState.value = ScanExecutionState.Completed(report, navigateToResults)
    }

    internal fun emitEvent(event: ScannerUiEvent) {
        _serviceEvents.tryEmit(event)
    }

    fun resetExecutionState() {
        if (_scanState.value !is ScanExecutionState.Scanning) {
            _scanState.value = ScanExecutionState.Idle
        }
    }

    fun clearSessionCache() {
        _latestCompletedReport.value = null
        _lastKnownPartialHosts.value = emptyList()
        if (_scanState.value !is ScanExecutionState.Scanning) {
            _scanState.value = ScanExecutionState.Idle
        }
    }

    fun startForegroundScan(
        context: Context,
        target: String,
        profile: ScanProfile,
        userId: String,
        navigateToResults: Boolean = true
    ) {
        val appContext = context.applicationContext
        inProcessFallbackJob?.cancel()
        val intent = Intent(appContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_START_SCAN
            putExtra(NetworkScanForegroundService.EXTRA_TARGET, target)
            putExtra(NetworkScanForegroundService.EXTRA_PROFILE, profile.name)
            putExtra(NetworkScanForegroundService.EXTRA_USER_ID, userId)
            putExtra(NetworkScanForegroundService.EXTRA_NAVIGATE_RESULTS, navigateToResults)
        }
        runCatching {
            ContextCompat.startForegroundService(appContext, intent)
        }.onFailure { err ->
            Log.w(TAG, "Foreground service restricted; using resilient in-app scan fallback", err)
            launchInProcessFallback(
                context = appContext,
                rawTarget = target,
                profile = profile,
                userId = userId,
                isLanSnapshot = false,
                navigateToResults = navigateToResults
            )
        }
    }

    fun startForegroundLanRefresh(context: Context, userId: String) {
        val appContext = context.applicationContext
        inProcessFallbackJob?.cancel()
        val intent = Intent(appContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_LAN_SNAPSHOT
            putExtra(NetworkScanForegroundService.EXTRA_USER_ID, userId)
            putExtra(NetworkScanForegroundService.EXTRA_NAVIGATE_RESULTS, false)
        }
        runCatching {
            ContextCompat.startForegroundService(appContext, intent)
        }.onFailure { err ->
            Log.w(TAG, "Foreground service restricted for LAN scan; using in-app fallback", err)
            launchInProcessFallback(
                context = appContext,
                rawTarget = "",
                profile = ScanProfile.QUICK,
                userId = userId,
                isLanSnapshot = true,
                navigateToResults = false
            )
        }
    }

    internal fun launchInProcessFallback(
        context: Context,
        rawTarget: String,
        profile: ScanProfile,
        userId: String,
        isLanSnapshot: Boolean,
        navigateToResults: Boolean
    ) {
        val appContext = context.applicationContext
        inProcessFallbackJob?.cancel()
        inProcessFallbackJob = coordinatorScope.launch {
            executeScanPipeline(
                appContext = appContext,
                rawTarget = rawTarget,
                profile = profile,
                userId = userId,
                isLanSnapshot = isLanSnapshot,
                navigateToResults = navigateToResults,
                onNotificationProgress = { _, _, _ -> },
                onCompletionNotification = { }
            )
        }
    }

    fun stopScan(context: Context) {
        inProcessFallbackJob?.cancel()
        inProcessFallbackJob = null
        val intent = Intent(context.applicationContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_STOP_SCAN
        }
        runCatching { context.applicationContext.startService(intent) }
        _scanState.value = ScanExecutionState.Idle
    }

    internal suspend fun executeScanPipeline(
        appContext: Context,
        rawTarget: String,
        profile: ScanProfile,
        userId: String,
        isLanSnapshot: Boolean,
        navigateToResults: Boolean,
        onNotificationProgress: (title: String, detail: String, pct: Int) -> Unit,
        onCompletionNotification: (ScanReport) -> Unit
    ) {
        val prefsManager = SecurePrefsManager(appContext)
        val baseSettings = prefsManager.loadSettings()
        val effectiveTarget = if (isLanSnapshot) {
            "LAN Subnet"
        } else {
            rawTarget.trim().ifBlank { baseSettings.lastTarget }
        }
        val updatedSettings = if (isLanSnapshot) baseSettings else baseSettings.copy(lastTarget = effectiveTarget)
        if (!isLanSnapshot) {
            runCatching { prefsManager.saveSettings(updatedSettings) }
        }

        if (updatedSettings.hapticsEnabled) {
            emitEvent(ScannerUiEvent.ScanStartedHaptic)
        }

        val liveStateLock = Any()
        val livePorts = mutableListOf<PortResult>()
        val liveHosts = mutableListOf<DiscoveredHost>()
        val lastNotifUpdateMs = AtomicLong(0L)

        updateScanState(
            ScanExecutionState.Scanning(
                target = effectiveTarget,
                profile = if (isLanSnapshot) ScanProfile.QUICK else profile,
                phaseLabel = "Scanner initialized...",
                progress = 0.03f,
                discoveredPorts = emptyList(),
                discoveredHosts = emptyList()
            )
        )

        try {
            val db = NetGuardDatabase.getInstance(appContext)
            val seeder = AssetCatalogSeeder(appContext, db.cveDao(), db.ouiDao())
            val intelClient = ExternalIntelClient()
            val engine = NetworkScannerEngine(
                context = appContext,
                cveDao = db.cveDao(),
                seeder = seeder,
                intelClient = intelClient
            )
            val firestoreRepo = FirestoreScanRepository(appContext)

            // Thread-safe progress callback: synchronized around mutable collections so concurrent
            // Dispatchers.IO host & port sweeps never throw ConcurrentModificationException.
            val progressCallback: suspend (ScanProgressUpdate) -> Unit = { update ->
                var playPing = false
                var portsSnapshot: List<PortResult>
                var hostsSnapshot: List<DiscoveredHost>
                synchronized(liveStateLock) {
                    update.discoveredPort?.let { p ->
                        livePorts.add(p)
                        if (updatedSettings.soundPingEnabled) {
                            playPing = true
                        }
                    }
                    update.discoveredHost?.let { h ->
                        if (liveHosts.none { it.ip == h.ip }) {
                            liveHosts.add(h)
                        }
                    }
                    portsSnapshot = livePorts.toList()
                    hostsSnapshot = liveHosts.toList()
                }
                if (playPing) {
                    emitEvent(ScannerUiEvent.PortDiscoveredPing)
                }

                updateScanState(
                    ScanExecutionState.Scanning(
                        target = effectiveTarget,
                        profile = if (isLanSnapshot) ScanProfile.QUICK else profile,
                        phaseLabel = update.phaseLabel,
                        progress = update.progress,
                        discoveredPorts = portsSnapshot,
                        discoveredHosts = hostsSnapshot
                    )
                )

                val now = System.currentTimeMillis()
                val prev = lastNotifUpdateMs.get()
                if ((now - prev >= 450L || update.progress >= 0.99f) && lastNotifUpdateMs.compareAndSet(prev, now)) {
                    val pct = (update.progress * 100f).toInt().coerceIn(1, 99)
                    val infoText = "${update.phaseLabel} • ${hostsSnapshot.size} host(s), ${portsSnapshot.size} open"
                    runCatching {
                        onNotificationProgress("Scanning $effectiveTarget ($pct%)", infoText, pct)
                    }
                }
            }

            val report = if (isLanSnapshot) {
                engine.scanRouterAndLanSnapshot(updatedSettings, progressCallback)
            } else {
                engine.runFullScan(
                    rawTarget = effectiveTarget,
                    profile = profile,
                    settings = updatedSettings,
                    onProgress = progressCallback
                )
            }

            val firestoreDocId = "scan_${report.timestampMillis}_${report.localId.take(8)}"
            val finalReport = report.copy(cloudId = firestoreDocId)

            // Publish completed state BEFORE optional side effects so persistence/widget/cloud hiccups never lose results
            if (updatedSettings.hapticsEnabled) {
                emitEvent(ScannerUiEvent.ScanCompletedHaptic)
            }
            publishCompleted(finalReport, navigateToResults)

            // Persist locally in Room when userId is present
            if (userId.isNotBlank()) {
                runCatching {
                    val serialized = ScanJsonSerializer.serializeFull(finalReport)
                    db.scanDao().upsertScan(
                        LocalScanEntity(
                            id = firestoreDocId,
                            userId = userId,
                            target = finalReport.target,
                            profile = finalReport.profile.label,
                            timestampMillis = finalReport.timestampMillis,
                            threatScore = finalReport.threatScore,
                            riskLevel = finalReport.riskLevel.name,
                            openPortsCount = finalReport.openPorts.size,
                            rawJson = serialized,
                            aiReport = null
                        )
                    )
                }.onFailure { err ->
                    if (err is CancellationException) throw err
                    Log.w(TAG, "Local Room save failed (results still active in UI): ${err.message}")
                }
            }

            // Update widget telemetry safely
            runCatching {
                prefsManager.saveLastWidgetSummary(
                    target = finalReport.target,
                    score = finalReport.threatScore,
                    riskLevel = finalReport.riskLevel.name
                )
                NetGuardWidgetProvider.refreshAll(appContext)
            }.onFailure { err ->
                if (err is CancellationException) throw err
                Log.w(TAG, "Widget update skipped: ${err.message}")
            }

            // Sync to Firestore when signed in with Google
            runCatching {
                val authedUser = Firebase.auth.currentUser
                if (userId.isNotBlank() && authedUser != null) {
                    firestoreRepo.saveScan(finalReport, firestoreDocId)
                        .onFailure { err -> Log.w(TAG, "Cloud sync deferred: ${err.message}") }
                }
            }

            runCatching { onCompletionNotification(finalReport) }
        } catch (e: CancellationException) {
            Log.i(TAG, "Network scan cancelled")
            throw e
        } catch (e: Throwable) {
            Log.e(TAG, "Network scan failed", e)
            updateScanState(
                ScanExecutionState.Error(e.localizedMessage ?: e.javaClass.simpleName ?: "Background scan failed.")
            )
        }
    }
}

class NetworkScanForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureScanServiceChannel(this)

        when (intent?.action) {
            ACTION_STOP_SCAN -> {
                activeJob?.cancel()
                activeJob = null
                ScanServiceCoordinator.updateScanState(ScanExecutionState.Idle)
                releaseLocks()
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_START_SCAN, ACTION_LAN_SNAPSHOT -> {
                val isLanSnapshot = intent.action == ACTION_LAN_SNAPSHOT
                val rawTarget = intent.getStringExtra(EXTRA_TARGET).orEmpty()
                val profileName = intent.getStringExtra(EXTRA_PROFILE) ?: ScanProfile.STANDARD.name
                val profile = ScanProfile.entries.firstOrNull { it.name == profileName } ?: ScanProfile.STANDARD
                val userId = intent.getStringExtra(EXTRA_USER_ID)
                    ?: Firebase.auth.currentUser?.uid.orEmpty()
                val navigateToResults = intent.getBooleanExtra(EXTRA_NAVIGATE_RESULTS, !isLanSnapshot)

                val initialLabel = if (isLanSnapshot) {
                    "Scanning router & connected LAN devices..."
                } else {
                    "Background scanner active: $rawTarget"
                }

                val fgStarted = runCatching {
                    startForegroundCompat(
                        buildProgressNotification(
                            title = "NetGuard Pro Scanner Running",
                            detail = initialLabel,
                            progressPct = 3
                        )
                    )
                    true
                }.onFailure { err ->
                    Log.w(TAG, "startForeground failed on device; falling back to in-process scan", err)
                }.getOrDefault(false)

                if (!fgStarted) {
                    stopSelf()
                    ScanServiceCoordinator.launchInProcessFallback(
                        context = applicationContext,
                        rawTarget = rawTarget,
                        profile = profile,
                        userId = userId,
                        isLanSnapshot = isLanSnapshot,
                        navigateToResults = navigateToResults
                    )
                    return START_NOT_STICKY
                }

                launchScanInForeground(
                    rawTarget = rawTarget,
                    profile = profile,
                    userId = userId,
                    isLanSnapshot = isLanSnapshot,
                    navigateToResults = navigateToResults
                )
                return START_REDELIVER_INTENT
            }

            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    private fun launchScanInForeground(
        rawTarget: String,
        profile: ScanProfile,
        userId: String,
        isLanSnapshot: Boolean,
        navigateToResults: Boolean
    ) {
        activeJob?.cancel()
        releaseLocks()
        acquireLocks()

        activeJob = serviceScope.launch {
            try {
                ScanServiceCoordinator.executeScanPipeline(
                    appContext = applicationContext,
                    rawTarget = rawTarget,
                    profile = profile,
                    userId = userId,
                    isLanSnapshot = isLanSnapshot,
                    navigateToResults = navigateToResults,
                    onNotificationProgress = { title, detail, pct ->
                        updateProgressNotification(title, detail, pct)
                    },
                    onCompletionNotification = { finalReport ->
                        postCompletionNotification(finalReport)
                    }
                )
            } finally {
                releaseLocks()
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun acquireLocks() {
        runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "NetGuardPro::ScanWakeLock")?.apply {
                setReferenceCounted(false)
                acquire(10L * 60L * 1000L)
            }
        }
        runCatching {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wm?.createWifiLock(mode, "NetGuardPro::ScanWifiLock")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseLocks() {
        runCatching {
            if (wakeLock?.isHeld == true) wakeLock?.release()
            wakeLock = null
        }
        runCatching {
            if (wifiLock?.isHeld == true) wifiLock?.release()
            wifiLock = null
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    private fun buildProgressNotification(
        title: String,
        detail: String,
        progressPct: Int
    ): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            2001,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, NetworkScanForegroundService::class.java).apply {
            action = ACTION_STOP_SCAN
        }
        val stopPending = PendingIntent.getService(
            this,
            2002,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_SCAN_PROGRESS)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, progressPct, false)
            .setContentIntent(openPending)
            .addAction(0, "Stop Scan", stopPending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateProgressNotification(title: String, detail: String, progressPct: Int) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        runCatching {
            NotificationManagerCompat.from(this)
                .notify(NOTIFICATION_ID, buildProgressNotification(title, detail, progressPct))
        }
    }

    private fun postCompletionNotification(report: ScanReport) {
        ScheduledScanWorker.ensureNotificationChannel(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            this,
            2003,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, ScheduledScanWorker.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Scan Complete: ${report.target} (${report.riskLevel.label})")
            .setContentText("${report.connectedDevices.size} devices • ${report.openPorts.size} open ports • Score ${report.threatScore}/100")
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        runCatching {
            NotificationManagerCompat.from(this).notify(COMPLETION_NOTIFICATION_ID, n)
        }
    }

    override fun onDestroy() {
        activeJob?.cancel()
        releaseLocks()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START_SCAN = "com.example.scanner.ACTION_START_SCAN"
        const val ACTION_LAN_SNAPSHOT = "com.example.scanner.ACTION_LAN_SNAPSHOT"
        const val ACTION_STOP_SCAN = "com.example.scanner.ACTION_STOP_SCAN"

        const val EXTRA_TARGET = "extra_target"
        const val EXTRA_PROFILE = "extra_profile"
        const val EXTRA_USER_ID = "extra_user_id"
        const val EXTRA_NAVIGATE_RESULTS = "extra_navigate_results"

        private const val CHANNEL_SCAN_PROGRESS = "scan_foreground_progress"
        private const val NOTIFICATION_ID = 4101
        private const val COMPLETION_NOTIFICATION_ID = 4102
        private const val TAG = "NetGuardScanFGS"

        fun ensureScanServiceChannel(context: Context) {
            runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                if (nm.getNotificationChannel(CHANNEL_SCAN_PROGRESS) == null) {
                    val ch = NotificationChannel(
                        CHANNEL_SCAN_PROGRESS,
                        context.getString(R.string.scan_service_channel_name),
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        description = context.getString(R.string.scan_service_channel_desc)
                        setShowBadge(false)
                    }
                    nm.createNotificationChannel(ch)
                }
            }
        }
    }
}
