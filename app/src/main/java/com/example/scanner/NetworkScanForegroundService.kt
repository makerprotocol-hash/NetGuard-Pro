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

object ScanServiceCoordinator {
    private val _scanState = MutableStateFlow<ScanExecutionState>(ScanExecutionState.Idle)
    val scanState: StateFlow<ScanExecutionState> = _scanState.asStateFlow()

    private val _latestCompletedReport = MutableStateFlow<Pair<ScanReport, Boolean>?>(null)
    val latestCompletedReport: StateFlow<Pair<ScanReport, Boolean>?> = _latestCompletedReport.asStateFlow()

    private val _serviceEvents = MutableSharedFlow<ScannerUiEvent>(extraBufferCapacity = 32)
    val serviceEvents: SharedFlow<ScannerUiEvent> = _serviceEvents.asSharedFlow()

    internal fun updateScanState(state: ScanExecutionState) {
        _scanState.value = state
    }

    internal fun publishCompleted(report: ScanReport, navigateToResults: Boolean) {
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

    fun startForegroundScan(
        context: Context,
        target: String,
        profile: ScanProfile,
        userId: String,
        navigateToResults: Boolean = true
    ) {
        val intent = Intent(context.applicationContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_START_SCAN
            putExtra(NetworkScanForegroundService.EXTRA_TARGET, target)
            putExtra(NetworkScanForegroundService.EXTRA_PROFILE, profile.name)
            putExtra(NetworkScanForegroundService.EXTRA_USER_ID, userId)
            putExtra(NetworkScanForegroundService.EXTRA_NAVIGATE_RESULTS, navigateToResults)
        }
        ContextCompat.startForegroundService(context.applicationContext, intent)
    }

    fun startForegroundLanRefresh(context: Context, userId: String) {
        val intent = Intent(context.applicationContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_LAN_SNAPSHOT
            putExtra(NetworkScanForegroundService.EXTRA_USER_ID, userId)
            putExtra(NetworkScanForegroundService.EXTRA_NAVIGATE_RESULTS, false)
        }
        ContextCompat.startForegroundService(context.applicationContext, intent)
    }

    fun stopScan(context: Context) {
        val intent = Intent(context.applicationContext, NetworkScanForegroundService::class.java).apply {
            action = NetworkScanForegroundService.ACTION_STOP_SCAN
        }
        runCatching { context.applicationContext.startService(intent) }
        _scanState.value = ScanExecutionState.Idle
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
                val userId = intent.getStringExtra(EXTRA_USER_ID) ?: "guest"
                val navigateToResults = intent.getBooleanExtra(EXTRA_NAVIGATE_RESULTS, !isLanSnapshot)

                val initialLabel = if (isLanSnapshot) {
                    "Scanning router & connected LAN devices..."
                } else {
                    "Background scanner active: $rawTarget"
                }
                startForegroundCompat(
                    buildProgressNotification(
                        title = "NetGuard Pro Scanner Running",
                        detail = initialLabel,
                        progressPct = 3
                    )
                )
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

        val prefsManager = SecurePrefsManager(applicationContext)
        val baseSettings = prefsManager.loadSettings()
        val effectiveTarget = if (isLanSnapshot) {
            "LAN Subnet"
        } else {
            rawTarget.trim().ifBlank { baseSettings.lastTarget }
        }
        val updatedSettings = if (isLanSnapshot) baseSettings else baseSettings.copy(lastTarget = effectiveTarget)
        if (!isLanSnapshot) {
            prefsManager.saveSettings(updatedSettings)
        }

        if (updatedSettings.hapticsEnabled) {
            ScanServiceCoordinator.emitEvent(ScannerUiEvent.ScanStartedHaptic)
        }

        val livePorts = mutableListOf<PortResult>()
        val liveHosts = mutableListOf<DiscoveredHost>()
        var lastNotifUpdateMs = 0L

        activeJob = serviceScope.launch {
            ScanServiceCoordinator.updateScanState(
                ScanExecutionState.Scanning(
                    target = effectiveTarget,
                    profile = if (isLanSnapshot) ScanProfile.QUICK else profile,
                    phaseLabel = "Foreground service initialized...",
                    progress = 0.03f,
                    discoveredPorts = emptyList(),
                    discoveredHosts = emptyList()
                )
            )

            try {
                val db = NetGuardDatabase.getInstance(applicationContext)
                val seeder = AssetCatalogSeeder(applicationContext, db.cveDao())
                val intelClient = ExternalIntelClient()
                val engine = NetworkScannerEngine(
                    context = applicationContext,
                    cveDao = db.cveDao(),
                    seeder = seeder,
                    intelClient = intelClient
                )
                val firestoreRepo = FirestoreScanRepository(applicationContext)

                val progressCallback: suspend (ScanProgressUpdate) -> Unit = { update ->
                    update.discoveredPort?.let { p ->
                        livePorts.add(p)
                        if (updatedSettings.soundPingEnabled) {
                            ScanServiceCoordinator.emitEvent(ScannerUiEvent.PortDiscoveredPing)
                        }
                    }
                    update.discoveredHost?.let { h ->
                        if (liveHosts.none { it.ip == h.ip }) liveHosts.add(h)
                    }
                    ScanServiceCoordinator.updateScanState(
                        ScanExecutionState.Scanning(
                            target = effectiveTarget,
                            profile = if (isLanSnapshot) ScanProfile.QUICK else profile,
                            phaseLabel = update.phaseLabel,
                            progress = update.progress,
                            discoveredPorts = livePorts.toList(),
                            discoveredHosts = liveHosts.toList()
                        )
                    )

                    val now = System.currentTimeMillis()
                    if (now - lastNotifUpdateMs >= 450L || update.progress >= 0.99f) {
                        lastNotifUpdateMs = now
                        val pct = (update.progress * 100f).toInt().coerceIn(1, 99)
                        val infoText = "${update.phaseLabel} • ${liveHosts.size} host(s), ${livePorts.size} open"
                        updateProgressNotification("Scanning $effectiveTarget ($pct%)", infoText, pct)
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

                // Persist locally in Room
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

                // Update widget telemetry
                prefsManager.saveLastWidgetSummary(
                    target = finalReport.target,
                    score = finalReport.threatScore,
                    riskLevel = finalReport.riskLevel.name
                )
                NetGuardWidgetProvider.refreshAll(applicationContext)

                // Sync to Firestore when signed in with Google
                val authedUser = runCatching { Firebase.auth.currentUser }.getOrNull()
                if (userId != "guest" && authedUser != null) {
                    firestoreRepo.saveScan(finalReport, firestoreDocId)
                        .onFailure { err -> Log.w(TAG, "Cloud sync deferred: ${err.message}") }
                }

                if (updatedSettings.hapticsEnabled) {
                    ScanServiceCoordinator.emitEvent(ScannerUiEvent.ScanCompletedHaptic)
                }

                ScanServiceCoordinator.publishCompleted(finalReport, navigateToResults)
                postCompletionNotification(finalReport)
            } catch (e: CancellationException) {
                Log.i(TAG, "Foreground network scan cancelled")
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Foreground network scan failed", e)
                ScanServiceCoordinator.updateScanState(
                    ScanExecutionState.Error(e.localizedMessage ?: "Background scan failed.")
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
        stopForeground(STOP_FOREGROUND_REMOVE)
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
            .setSmallIcon(R.mipmap.ic_launcher)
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
        val nm = NotificationManagerCompat.from(this)
        nm.notify(NOTIFICATION_ID, buildProgressNotification(title, detail, progressPct))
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
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("Scan Complete: ${report.target} (${report.riskLevel.label})")
            .setContentText("${report.connectedDevices.size} devices • ${report.openPorts.size} open ports • Score ${report.threatScore}/100")
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        NotificationManagerCompat.from(this).notify(COMPLETION_NOTIFICATION_ID, n)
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
