package com.example.security

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat

data class PermissionStatusSummary(
    val locationGranted: Boolean,
    val backgroundLocationGranted: Boolean,
    val bluetoothGranted: Boolean,
    val nearbyWifiGranted: Boolean,
    val notificationsGranted: Boolean,
    val locationServicesEnabled: Boolean,
    val batteryOptimizationIgnored: Boolean,
    val wifiEnabled: Boolean,
    val missingLabels: List<String>,
    val backgroundMissingLabels: List<String>
) {
    val allPermissionsGranted: Boolean
        get() = locationGranted && bluetoothGranted && nearbyWifiGranted && notificationsGranted

    val readyForFullScan: Boolean
        get() = allPermissionsGranted && locationServicesEnabled

    val readyForUnrestrictedBackground: Boolean
        get() = readyForFullScan && backgroundLocationGranted && batteryOptimizationIgnored
}

object PermissionHelper {

    fun requiredRuntimePermissions(): Array<String> = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            add(Manifest.permission.NEARBY_WIFI_DEVICES)
            add(Manifest.permission.POST_NOTIFICATIONS)
        }
    }.toTypedArray()

    fun backgroundLocationPermissionOrNull(): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Manifest.permission.ACCESS_BACKGROUND_LOCATION
        } else null

    fun isLocationPermissionGranted(context: Context): Boolean =
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

    fun isBackgroundLocationGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_BACKGROUND_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            isLocationPermissionGranted(context)
        }
    }

    fun isBluetoothPermissionGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.BLUETOOTH_SCAN
            ) == PackageManager.PERMISSION_GRANTED &&
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.BLUETOOTH_CONNECT
                ) == PackageManager.PERMISSION_GRANTED
        } else {
            isLocationPermissionGranted(context)
        }
    }

    fun isNearbyWifiGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            isLocationPermissionGranted(context)
        }
    }

    fun isNotificationsGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    fun isLocationServicesEnabled(context: Context): Boolean = runCatching {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return false
        LocationManagerCompat.isLocationEnabled(lm)
    }.getOrDefault(false)

    fun isBatteryOptimizationIgnored(context: Context): Boolean = runCatching {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            ?: return true
        pm.isIgnoringBatteryOptimizations(context.packageName)
    }.getOrDefault(false)

    fun isWifiEnabled(context: Context): Boolean = runCatching {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return false
        wm.isWifiEnabled
    }.getOrDefault(false)

    fun checkStatus(context: Context): PermissionStatusSummary {
        val loc = isLocationPermissionGranted(context)
        val bgLoc = isBackgroundLocationGranted(context)
        val bt = isBluetoothPermissionGranted(context)
        val wifi = isNearbyWifiGranted(context)
        val notif = isNotificationsGranted(context)
        val gps = isLocationServicesEnabled(context)
        val battery = isBatteryOptimizationIgnored(context)
        val wifiOn = isWifiEnabled(context)

        val missing = buildList {
            if (!loc) add("Precise Location (Wi-Fi SSID/BSSID & LAN)")
            if (!wifi) add("Nearby Wi-Fi Devices (Android 13+)")
            if (!bt) add("Bluetooth Scan & Connect (BLE Recon)")
            if (!notif) add("Notifications (Foreground & Threat Alerts)")
            if (!gps) add("Device Location Services (GPS toggle OFF)")
        }

        val bgMissing = buildList {
            if (!bgLoc) add("Background Location ('Allow all the time' for scheduled Wi-Fi/BSSID scans)")
            if (!battery) add("Unrestricted Battery (Prevents Android/OEM from killing background scans)")
        }

        return PermissionStatusSummary(
            locationGranted = loc,
            backgroundLocationGranted = bgLoc,
            bluetoothGranted = bt,
            nearbyWifiGranted = wifi,
            notificationsGranted = notif,
            locationServicesEnabled = gps,
            batteryOptimizationIgnored = battery,
            wifiEnabled = wifiOn,
            missingLabels = missing,
            backgroundMissingLabels = bgMissing
        )
    }

    fun openAppSettings(context: Context) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null)
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(intent) }
    }

    fun openLocationSettings(context: Context) {
        val intent = Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(intent) }
    }

    fun requestIgnoreBatteryOptimizations(context: Context) {
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}")
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val opened = runCatching {
            context.startActivity(direct)
            true
        }.getOrDefault(false)
        if (!opened) {
            val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { context.startActivity(fallback) }
        }
    }
}
