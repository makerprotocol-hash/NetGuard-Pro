package com.example.worker

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequest
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.example.BuildConfig
import com.example.MainActivity
import com.example.R
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.LocalScanEntity
import com.example.data.local.NetGuardDatabase
import com.example.data.remote.ExternalIntelClient
import com.example.data.remote.FirestoreScanRepository
import com.example.model.AuditDriftSummary
import com.example.model.ConnectedDeviceDetail
import com.example.model.ScanJsonSerializer
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScannerSettings
import com.example.model.ScheduledAuditTelemetry
import com.example.scanner.NetworkScannerEngine
import com.example.security.SecurePrefsManager
import com.example.widget.NetGuardWidgetProvider
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.CancellationException
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Pure baseline drift analyzer comparing a scheduled audit snapshot against the prior
 * persisted scan report for port exposure, CVEs, score changes, and newly joined LAN devices.
 */
object AuditDriftAnalyzer {

    fun compareWithPrevious(previous: ScanReport?, current: ScanReport): AuditDriftSummary {
        if (previous == null) {
            return AuditDriftSummary(
                hasBaseline = false,
                scoreDelta = 0,
                newlyOpenedPorts = emptyList(),
                closedPorts = emptyList(),
                newDevices = emptyList(),
                newCves = emptyList(),
                highRiskInitialFinding = current.threatScore >= 61
            )
        }

        val prevPorts = previous.openPorts.map { it.port }.toSet()
        val currPorts = current.openPorts.map { it.port }.toSet()
        val newlyOpenedPorts = (currPorts - prevPorts).sorted()
        val closedPorts = (prevPorts - currPorts).sorted()

        val prevDeviceKeys = previous.connectedDevices.map { deviceKey(it) }.toSet()
        val newDevices = current.connectedDevices.filter { dev ->
            !dev.isThisDevice && deviceKey(dev) !in prevDeviceKeys
        }

        val prevCves = previous.allCves.map { it.cveId }.toSet()
        val newCves = current.allCves.map { it.cveId }.distinct().filter { it !in prevCves }

        return AuditDriftSummary(
            hasBaseline = true,
            scoreDelta = current.threatScore - previous.threatScore,
            newlyOpenedPorts = newlyOpenedPorts,
            closedPorts = closedPorts,
            newDevices = newDevices,
            newCves = newCves,
            highRiskInitialFinding = false
        )
    }

    private fun deviceKey(device: ConnectedDeviceDetail): String {
        val cleanMac = device.mac.trim().uppercase(Locale.US)
        return if (cleanMac.isNotBlank() && cleanMac != "00:00:00:00:00:00") {
            "mac:$cleanMac"
        } else {
            "ip:${device.ip.trim()}"
        }
    }
}

class ScheduledScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = SecurePrefsManager(applicationContext)
        val settings = prefs.loadSettings()

        val target = inputData.getString(KEY_TARGET)
            ?.takeIf { it.isNotBlank() }
            ?: settings.lastTarget.ifBlank { "192.168.1.1" }
        val profileName = inputData.getString(KEY_PROFILE) ?: settings.scheduledProfile.name
        val profile = ScanProfile.entries.firstOrNull { it.name == profileName } ?: settings.scheduledProfile
        val alertOnNewDevice = inputData.getBoolean(KEY_ALERT_NEW_DEVICE, settings.scheduledAlertOnNewDevice)
        val triggerSource = inputData.getString(KEY_TRIGGER_SOURCE) ?: "periodic"

        val uid = runCatching { Firebase.auth.currentUser?.uid }.getOrNull()
        if (uid.isNullOrBlank()) {
            prefs.saveScheduledAuditTelemetry(
                ScheduledAuditTelemetry(
                    lastRunTimestampMillis = System.currentTimeMillis(),
                    lastTarget = target,
                    lastProfile = profile.label,
                    lastStatus = "SKIPPED_AUTH",
                    lastThreatScore = -1,
                    triggerSource = triggerSource
                )
            )
            return Result.success(
                workDataOf(
                    KEY_RESULT_STATUS to "skipped_unauthenticated",
                    KEY_TARGET to target
                )
            )
        }

        val db = NetGuardDatabase.getInstance(applicationContext)
        val previousEntity = db.scanDao().getLatestScanForUser(uid)
        val previousReport = previousEntity?.let { entity ->
            ScanJsonSerializer.deserializeFull(entity.rawJson, entity.id)
        }

        val seeder = AssetCatalogSeeder(applicationContext, db.cveDao(), db.ouiDao())
        val engine = NetworkScannerEngine(
            context = applicationContext,
            cveDao = db.cveDao(),
            seeder = seeder,
            intelClient = ExternalIntelClient()
        )

        return try {
            val report = engine.runFullScan(
                rawTarget = target,
                profile = profile,
                settings = settings,
                onProgress = {}
            )
            val docId = "scan_${report.timestampMillis}_${report.localId.take(8)}"
            val finalReport = report.copy(cloudId = docId)

            db.scanDao().upsertScan(
                LocalScanEntity(
                    id = docId,
                    userId = uid,
                    target = finalReport.target,
                    profile = finalReport.profile.label,
                    timestampMillis = finalReport.timestampMillis,
                    threatScore = finalReport.threatScore,
                    riskLevel = finalReport.riskLevel.name,
                    openPortsCount = finalReport.openPorts.size,
                    rawJson = ScanJsonSerializer.serializeFull(finalReport),
                    aiReport = null
                )
            )
            runCatching { FirestoreScanRepository(applicationContext).saveScan(finalReport, docId) }
            prefs.saveLastWidgetSummary(finalReport.target, finalReport.threatScore, finalReport.riskLevel.name)
            runCatching { NetGuardWidgetProvider.refreshAll(applicationContext) }

            val drift = AuditDriftAnalyzer.compareWithPrevious(previousReport, finalReport)
            prefs.saveScheduledAuditTelemetry(
                ScheduledAuditTelemetry(
                    lastRunTimestampMillis = finalReport.timestampMillis,
                    lastTarget = finalReport.target,
                    lastProfile = finalReport.profile.label,
                    lastStatus = "COMPLETED",
                    lastThreatScore = finalReport.threatScore,
                    scoreDelta = drift.scoreDelta,
                    newDeviceCount = drift.newDevices.size,
                    newOpenPortsCount = drift.newlyOpenedPorts.size,
                    triggerSource = triggerSource
                )
            )

            if (drift.shouldNotify(alertOnNewDevice)) {
                runCatching {
                    postSecurityAlert(
                        target = finalReport.target,
                        oldScore = previousReport?.threatScore ?: finalReport.threatScore,
                        newScore = finalReport.threatScore,
                        risk = finalReport.riskLevel.name,
                        drift = drift
                    )
                }
            }

            Result.success(
                workDataOf(
                    KEY_RESULT_STATUS to "completed",
                    KEY_RESULT_SCORE to finalReport.threatScore,
                    KEY_RESULT_NEW_DEVICES to drift.newDevices.size,
                    KEY_RESULT_NEW_PORTS to drift.newlyOpenedPorts.size,
                    KEY_TARGET to finalReport.target
                )
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (err: Throwable) {
            if (BuildConfig.DEBUG) {
                Log.w(TAG, "Scheduled audit failed on attempt $runAttemptCount", err)
            }
            val terminal = err is IllegalArgumentException || runAttemptCount >= MAX_RETRY_ATTEMPTS
            prefs.saveScheduledAuditTelemetry(
                ScheduledAuditTelemetry(
                    lastRunTimestampMillis = System.currentTimeMillis(),
                    lastTarget = target,
                    lastProfile = profile.label,
                    lastStatus = if (terminal) "FAILED" else "RETRYING",
                    lastThreatScore = previousEntity?.threatScore ?: -1,
                    triggerSource = triggerSource
                )
            )
            if (terminal) {
                Result.failure(
                    workDataOf(
                        KEY_RESULT_STATUS to "failed",
                        KEY_ERROR to (err.localizedMessage ?: err.javaClass.simpleName)
                    )
                )
            } else {
                Result.retry()
            }
        }
    }

    private fun postSecurityAlert(
        target: String,
        oldScore: Int,
        newScore: Int,
        risk: String,
        drift: AuditDriftSummary
    ) {
        ensureNotificationChannel(applicationContext)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(applicationContext, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            applicationContext,
            1001,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val details = buildList {
            if (drift.hasBaseline && drift.scoreDelta > 0) {
                add("Threat score $oldScore -> $newScore ($risk)")
            } else {
                add("Risk score $newScore/100 ($risk)")
            }
            if (drift.newlyOpenedPorts.isNotEmpty()) {
                add("New open ports: ${drift.newlyOpenedPorts.take(5).joinToString()}")
            }
            if (drift.newDevices.isNotEmpty()) {
                add("${drift.newDevices.size} new LAN device(s) joined")
            }
            if (drift.newCves.isNotEmpty()) {
                add("${drift.newCves.size} new CVE(s)")
            }
        }.joinToString(" • ")

        val title = when {
            drift.newDevices.isNotEmpty() -> "Watchdog Alert: ${drift.newDevices.size} New Device(s) on $target"
            drift.newlyOpenedPorts.isNotEmpty() -> "Watchdog Alert: New Open Port(s) on $target"
            else -> "Security Drift Detected on $target"
        }

        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(details)
            .setStyle(NotificationCompat.BigTextStyle().bigText(details))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()

        NotificationManagerCompat.from(applicationContext).notify(1001, notification)
    }

    companion object {
        const val CHANNEL_ID = "security_alerts"
        const val WORK_NAME = "netguard_periodic_scan"
        const val WORK_NAME_MANUAL = "netguard_manual_watchdog"
        const val TAG_WORK_ROOT = "netguard_watchdog_work"
        const val TAG_RECURRING_AUDIT = "netguard_recurring_audit"
        const val TAG_ONE_TIME_AUDIT = "netguard_one_time_audit"

        const val KEY_TARGET = "target"
        const val KEY_PROFILE = "profile"
        const val KEY_ALERT_NEW_DEVICE = "alert_new_device"
        const val KEY_TRIGGER_SOURCE = "trigger_source"
        const val KEY_RESULT_STATUS = "result_status"
        const val KEY_RESULT_SCORE = "result_score"
        const val KEY_RESULT_NEW_DEVICES = "result_new_devices"
        const val KEY_RESULT_NEW_PORTS = "result_new_ports"
        const val KEY_ERROR = "error_message"

        private const val TAG = "NetGuardWatchdogWorker"
        private const val MAX_RETRY_ATTEMPTS = 2

        fun ensureNotificationChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = context.getString(R.string.notification_channel_desc)
                }
                nm.createNotificationChannel(channel)
            }
        }

        fun buildConstraints(
            wifiOnly: Boolean,
            batteryNotLow: Boolean,
            requiresCharging: Boolean
        ): Constraints = Constraints.Builder()
            .setRequiredNetworkType(if (wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED)
            .setRequiresBatteryNotLow(batteryNotLow)
            .setRequiresCharging(requiresCharging)
            .build()

        fun buildInputData(
            settings: ScannerSettings,
            triggerSource: String
        ): Data = workDataOf(
            KEY_TARGET to settings.lastTarget.ifBlank { "192.168.1.1" },
            KEY_PROFILE to settings.scheduledProfile.name,
            KEY_ALERT_NEW_DEVICE to settings.scheduledAlertOnNewDevice,
            KEY_TRIGGER_SOURCE to triggerSource
        )

        fun buildPeriodicRequest(settings: ScannerSettings): PeriodicWorkRequest {
            val hours = settings.scheduledIntervalHours.coerceAtLeast(6).toLong()
            val constraints = buildConstraints(
                wifiOnly = settings.scheduledWifiOnly,
                batteryNotLow = settings.scheduledBatteryNotLow,
                requiresCharging = settings.scheduledRequiresCharging
            )
            return PeriodicWorkRequestBuilder<ScheduledScanWorker>(hours, TimeUnit.HOURS)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 5L, TimeUnit.MINUTES)
                .setInputData(buildInputData(settings, triggerSource = "periodic"))
                .addTag(TAG_WORK_ROOT)
                .addTag(TAG_RECURRING_AUDIT)
                .build()
        }

        fun buildOneTimeRequest(settings: ScannerSettings): OneTimeWorkRequest {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            return OneTimeWorkRequestBuilder<ScheduledScanWorker>()
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 2L, TimeUnit.MINUTES)
                .setInputData(buildInputData(settings, triggerSource = "manual"))
                .addTag(TAG_WORK_ROOT)
                .addTag(TAG_ONE_TIME_AUDIT)
                .build()
        }

        fun schedulePeriodic(context: Context, settings: ScannerSettings) {
            val wm = WorkManager.getInstance(context.applicationContext)
            if (!settings.scheduledScansEnabled) {
                wm.cancelUniqueWork(WORK_NAME)
                return
            }
            val req = buildPeriodicRequest(settings)
            wm.enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
        }

        fun schedulePeriodic(context: Context, enabled: Boolean, intervalHours: Int) {
            val prefs = SecurePrefsManager(context.applicationContext)
            val current = prefs.loadSettings().copy(
                scheduledScansEnabled = enabled,
                scheduledIntervalHours = intervalHours
            )
            schedulePeriodic(context, current)
        }

        fun syncSchedule(context: Context, settings: ScannerSettings) {
            runCatching { schedulePeriodic(context, settings) }
        }

        fun triggerOneTimeQuickScan(
            context: Context,
            settings: ScannerSettings = SecurePrefsManager(context.applicationContext).loadSettings()
        ) {
            val wm = WorkManager.getInstance(context.applicationContext)
            val req = buildOneTimeRequest(settings)
            wm.enqueueUniqueWork(WORK_NAME_MANUAL, ExistingWorkPolicy.REPLACE, req)
        }

        fun mapPrimaryWorkStateLabel(infos: List<WorkInfo>, enabled: Boolean): Triple<String, Boolean, Long> {
            val running = infos.firstOrNull { it.state == WorkInfo.State.RUNNING }
            if (running != null) {
                return Triple("RUNNING", true, running.nextScheduleTimeMillis.coerceAtLeast(0L))
            }
            val periodic = infos.firstOrNull { TAG_RECURRING_AUDIT in it.tags && it.state != WorkInfo.State.CANCELLED }
            val anyActive = periodic ?: infos.firstOrNull { it.state != WorkInfo.State.CANCELLED }
            if (anyActive != null) {
                val label = when (anyActive.state) {
                    WorkInfo.State.ENQUEUED -> "ARMED"
                    WorkInfo.State.RUNNING -> "RUNNING"
                    WorkInfo.State.SUCCEEDED -> "COMPLETED"
                    WorkInfo.State.FAILED -> "FAILED"
                    WorkInfo.State.BLOCKED -> "WAITING"
                    WorkInfo.State.CANCELLED -> if (enabled) "ARMED" else "DISABLED"
                }
                return Triple(label, false, anyActive.nextScheduleTimeMillis.coerceAtLeast(0L))
            }
            return Triple(if (enabled) "ARMED" else "DISABLED", false, 0L)
        }
    }
}
