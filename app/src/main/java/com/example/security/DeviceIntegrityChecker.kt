package com.example.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

data class IntegrityReport(
    val isRooted: Boolean,
    val indicators: List<String>
)

object DeviceIntegrityChecker {
    private val suPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/system/app/Superuser.apk",
        "/system/bin/.ext/.su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su"
    )

    private val rootPackages = listOf(
        "com.topjohnwu.magisk",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.noshufou.android.su"
    )

    fun check(context: Context): IntegrityReport {
        val indicators = mutableListOf<String>()

        val buildTags = Build.TAGS
        if (buildTags != null && buildTags.contains("test-keys")) {
            indicators += "ROM signed with test-keys"
        }

        suPaths.forEach { path ->
            if (runCatching { File(path).exists() }.getOrDefault(false)) {
                indicators += "Binary present: $path"
            }
        }

        val pm = context.packageManager
        rootPackages.forEach { pkg ->
            val installed = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            }.getOrDefault(false)
            if (installed) {
                indicators += "Root manager detected: $pkg"
            }
        }

        return IntegrityReport(
            isRooted = indicators.isNotEmpty(),
            indicators = indicators
        )
    }
}
