package com.example.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import com.example.MainActivity
import com.example.R
import com.example.security.SecurePrefsManager
import com.example.worker.ScheduledScanWorker
import com.google.firebase.Firebase
import com.google.firebase.auth.auth

class NetGuardWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (appWidgetId in appWidgetIds) {
            updateWidget(context, appWidgetManager, appWidgetId)
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_SCAN_NOW) {
            val signedIn = runCatching { Firebase.auth.currentUser != null }.getOrDefault(false)
            if (signedIn) {
                ScheduledScanWorker.triggerOneTimeQuickScan(context)
                refreshAll(context, scanningNow = true)
            } else {
                refreshAll(context, scanningNow = false)
            }
        }
    }

    companion object {
        const val ACTION_SCAN_NOW = "com.example.ACTION_WIDGET_SCAN_NOW"

        fun refreshAll(context: Context, scanningNow: Boolean = false) {
            val mgr = AppWidgetManager.getInstance(context)
            val ids = mgr.getAppWidgetIds(ComponentName(context, NetGuardWidgetProvider::class.java))
            for (id in ids) {
                updateWidget(context, mgr, id, scanningNow)
            }
        }

        private fun updateWidget(
            context: Context,
            appWidgetManager: AppWidgetManager,
            appWidgetId: Int,
            scanningNow: Boolean = false
        ) {
            val prefs = SecurePrefsManager(context)
            val (target, score, risk) = prefs.getLastWidgetSummary()
            val signedIn = runCatching { Firebase.auth.currentUser != null }.getOrDefault(false)

            val views = RemoteViews(context.packageName, R.layout.widget_netguard)
            views.setTextViewText(R.id.widget_target, "Target: $target")
            views.setTextViewText(
                R.id.widget_score,
                if (score >= 0) "$score/100 $risk" else "Score: --"
            )
            views.setTextViewText(
                R.id.widget_subtitle,
                when {
                    !signedIn -> "Sign in via app to scan"
                    scanningNow -> "Quick top-20 audit running..."
                    else -> "Tap Scan Now for quick top-20 audit"
                }
            )

            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val openPending = PendingIntent.getActivity(
                context, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            views.setOnClickPendingIntent(R.id.widget_root, openPending)

            val scanPending = if (signedIn) {
                val scanIntent = Intent(context, NetGuardWidgetProvider::class.java).apply {
                    action = ACTION_SCAN_NOW
                }
                PendingIntent.getBroadcast(
                    context, 1, scanIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            } else {
                openPending
            }
            views.setOnClickPendingIntent(R.id.widget_scan_button, scanPending)

            appWidgetManager.updateAppWidget(appWidgetId, views)
        }
    }
}
