package com.example.security

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat

data class PermissionStatusSummary(
    val locationGranted: Boolean,
    val bluetoothGranted: Boolean,
    val nearbyWifiGranted: Boolean,
    val notificationsGranted: Boolean,
    val locationServicesEnabled: Boolean,
    val missingLabels: List<String>
) {
    val allPermissionsGranted: Boolean
        get() = locationGranted && bluetoothGranted && nearbyWifiGranted && notificationsGranted

    val readyForFullScan: Boolean
        get() = allPermissionsGranted && locationServicesEnabled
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

    fun isLocationPermissionGranted(context: Context): Boolean =
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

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

    fun checkStatus(context: Context): PermissionStatusSummary {
        val loc = isLocationPermissionGranted(context)
        val bt = isBluetoothPermissionGranted(context)
        val wifi = isNearbyWifiGranted(context)
        val notif = isNotificationsGranted(context)
        val gps = isLocationServicesEnabled(context)

        val missing = buildList {
            if (!loc) add("Precise Location (Wi-Fi SSID/BSSID & LAN)")
            if (!wifi) add("Nearby Wi-Fi Devices (Android 13+)")
            if (!bt) add("Bluetooth Scan & Connect (BLE Recon)")
            if (!notif) add("Notifications (Scheduled Threat Alerts)")
            if (!gps) add("Device Location Services (GPS toggle OFF)")
        }

        return PermissionStatusSummary(
            locationGranted = loc,
            bluetoothGranted = bt,
            nearbyWifiGranted = wifi,
            notificationsGranted = notif,
            locationServicesEnabled = gps,
            missingLabels = missing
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
}
