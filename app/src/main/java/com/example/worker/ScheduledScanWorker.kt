package com.example.worker

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.MainActivity
import com.example.R
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.LocalScanEntity
import com.example.data.local.NetGuardDatabase
import com.example.data.remote.ExternalIntelClient
import com.example.data.remote.FirestoreScanRepository
import com.example.model.ScanJsonSerializer
import com.example.model.ScanProfile
import com.example.scanner.NetworkScannerEngine
import com.example.security.SecurePrefsManager
import com.example.widget.NetGuardWidgetProvider
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import java.util.concurrent.TimeUnit

class ScheduledScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = SecurePrefsManager(applicationContext)
        val settings = prefs.loadSettings()
        val target = settings.lastTarget.ifBlank { "192.168.1.1" }

        val db = NetGuardDatabase.getInstance(applicationContext)
        val previousScore = db.scanDao().getLatestScan()?.threatScore ?: -1

        val seeder = AssetCatalogSeeder(applicationContext, db.cveDao(), db.ouiDao())
        val engine = NetworkScannerEngine(
            context = applicationContext,
            cveDao = db.cveDao(),
            seeder = seeder,
            intelClient = ExternalIntelClient()
        )

        val uid = runCatching { Firebase.auth.currentUser?.uid }.getOrNull()
            ?: return Result.success()

        return runCatching {
            val report = engine.runFullScan(
                rawTarget = target,
                profile = ScanProfile.QUICK,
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

            if (previousScore in 0 until report.threatScore) {
                runCatching {
                    postSecurityAlert(
                        target = report.target,
                        oldScore = previousScore,
                        newScore = report.threatScore,
                        risk = report.riskLevel.name
                    )
                }
            }
            Result.success()
        }.getOrElse {
            Result.retry()
        }
    }

    private fun postSecurityAlert(target: String, oldScore: Int, newScore: Int, risk: String) {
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

        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("New Threat Detected on $target")
            .setContentText("Threat score increased from $oldScore to $newScore ($risk).")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()

        NotificationManagerCompat.from(applicationContext).notify(1001, notification)
    }

    companion object {
        const val CHANNEL_ID = "security_alerts"
        private const val WORK_NAME = "netguard_periodic_scan"

        fun ensureNotificationChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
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

        fun schedulePeriodic(context: Context, enabled: Boolean, intervalHours: Int) {
            val wm = WorkManager.getInstance(context.applicationContext)
            if (!enabled) {
                wm.cancelUniqueWork(WORK_NAME)
                return
            }
            val hours = intervalHours.coerceAtLeast(12).toLong()
            val req = PeriodicWorkRequestBuilder<ScheduledScanWorker>(hours, TimeUnit.HOURS).build()
            wm.enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
        }

        fun triggerOneTimeQuickScan(context: Context) {
            val req = OneTimeWorkRequestBuilder<ScheduledScanWorker>().build()
            WorkManager.getInstance(context.applicationContext).enqueue(req)
        }
    }
}
