package com.example.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.example.model.AppLanguage
import com.example.model.ModuleFlags
import com.example.model.ScanProfile
import com.example.model.ScannerSettings
import com.example.model.ScheduledAuditTelemetry
import com.example.ui.theme.ThemeMode
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed AndroidKeyStore AES-256-GCM encrypted preferences store.
 * Keeps third-party API keys (Shodan, Censys) encrypted at rest without
 * hardcoded keys or deprecated MasterKeys.
 */
class SecurePrefsManager(context: Context) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun encrypt(plainText: String): String {
        if (plainText.isEmpty()) return ""
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val cipherText = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(1 + iv.size + cipherText.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(cipherText, 0, combined, 1 + iv.size, cipherText.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String?): String {
        if (encoded.isNullOrBlank()) return ""
        return try {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            val ivLen = combined[0].toInt() and 0xFF
            val iv = combined.copyOfRange(1, 1 + ivLen)
            val cipherText = combined.copyOfRange(1 + ivLen, combined.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(cipherText), Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }

    fun saveShodanApiKey(key: String) {
        prefs.edit().putString(KEY_SHODAN_ENC, encrypt(key.trim())).apply()
    }

    fun getShodanApiKey(): String = decrypt(prefs.getString(KEY_SHODAN_ENC, null))

    fun saveCensysApiKey(key: String) {
        prefs.edit().putString(KEY_CENSYS_ENC, encrypt(key.trim())).apply()
    }

    fun getCensysApiKey(): String = decrypt(prefs.getString(KEY_CENSYS_ENC, null))

    private fun geminiKeyPrefName(userId: String): String =
        if (userId.isBlank()) KEY_GEMINI_ENC else "${KEY_GEMINI_ENC}_${userId.trim()}"

    private fun geminiModelPrefName(userId: String): String =
        if (userId.isBlank()) KEY_GEMINI_MODEL else "${KEY_GEMINI_MODEL}_${userId.trim()}"

    fun saveUserGeminiApiKey(userId: String, key: String) {
        prefs.edit().putString(geminiKeyPrefName(userId), encrypt(key.trim())).apply()
    }

    fun getUserGeminiApiKey(userId: String): String =
        decrypt(prefs.getString(geminiKeyPrefName(userId), null))

    fun saveUserGeminiModel(userId: String, model: String) {
        val clean = model.trim().ifBlank { "AUTO" }
        prefs.edit().putString(geminiModelPrefName(userId), clean).apply()
    }

    fun getUserGeminiModel(userId: String): String =
        prefs.getString(geminiModelPrefName(userId), "AUTO")?.ifBlank { "AUTO" } ?: "AUTO"

    fun loadSettings(userId: String = ""): ScannerSettings {
        val themeStr = prefs.getString(KEY_THEME, ThemeMode.DARK.name) ?: ThemeMode.DARK.name
        val langStr = prefs.getString(KEY_LANGUAGE, AppLanguage.ENGLISH.name) ?: AppLanguage.ENGLISH.name
        val customPortsStr = prefs.getString(KEY_CUSTOM_PORTS, "22,80,443,445,3306,3389,6379,8080,8443")
            ?: "22,80,443,445,3306,3389,6379,8080,8443"
        val customPorts = customPortsStr.split(",")
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
            .distinct()
            .sorted()

        return ScannerSettings(
            timeoutMs = prefs.getInt(KEY_TIMEOUT_MS, 700),
            maxConcurrency = prefs.getInt(KEY_CONCURRENCY, 100),
            portRangeStart = prefs.getInt(KEY_PORT_START, 1),
            portRangeEnd = prefs.getInt(KEY_PORT_END, 1024),
            customPorts = customPorts,
            shodanApiKey = getShodanApiKey(),
            censysApiKey = getCensysApiKey(),
            userGeminiApiKey = getUserGeminiApiKey(userId),
            userGeminiModel = getUserGeminiModel(userId),
            scheduledScansEnabled = prefs.getBoolean(KEY_SCHEDULED_SCANS, false),
            scheduledIntervalHours = prefs.getInt(KEY_SCHEDULE_HOURS, 24),
            scheduledProfile = ScanProfile.entries.firstOrNull {
                it.name == prefs.getString(KEY_SCHEDULE_PROFILE, ScanProfile.QUICK.name)
            } ?: ScanProfile.QUICK,
            scheduledWifiOnly = prefs.getBoolean(KEY_SCHEDULE_WIFI_ONLY, true),
            scheduledBatteryNotLow = prefs.getBoolean(KEY_SCHEDULE_BATTERY_NOT_LOW, true),
            scheduledRequiresCharging = prefs.getBoolean(KEY_SCHEDULE_REQUIRES_CHARGING, false),
            scheduledAlertOnNewDevice = prefs.getBoolean(KEY_SCHEDULE_ALERT_NEW_DEVICE, true),
            soundPingEnabled = prefs.getBoolean(KEY_SOUND_PING, false),
            hapticsEnabled = prefs.getBoolean(KEY_HAPTICS, true),
            autoRunAi = prefs.getBoolean(KEY_AUTO_RUN_AI, true),
            maxSubnetHosts = prefs.getInt(KEY_MAX_SUBNET_HOSTS, 254),
            portRetryCount = prefs.getInt(KEY_PORT_RETRIES, 0),
            userAgent = prefs.getString(KEY_USER_AGENT, "NetGuardPro/1.0") ?: "NetGuardPro/1.0",
            useRootMode = prefs.getBoolean(KEY_USE_ROOT_MODE, false),
            dnsProvider = prefs.getString(KEY_DNS_PROVIDER, "Cloudflare (1.1.1.1)") ?: "Cloudflare (1.1.1.1)",
            speedTestPayloadMb = prefs.getInt(KEY_SPEEDTEST_MB, 10),
            wifiAutoRefreshSec = prefs.getInt(KEY_WIFI_AUTOREFRESH, 0),
            alertOpenWifi = prefs.getBoolean(KEY_ALERT_OPEN_WIFI, true),
            themeMode = ThemeMode.entries.firstOrNull { it.name == themeStr } ?: ThemeMode.DARK,
            language = AppLanguage.entries.firstOrNull { it.name == langStr } ?: AppLanguage.ENGLISH,
            lastTarget = prefs.getString(KEY_LAST_TARGET, "192.168.1.1") ?: "192.168.1.1",
            modules = ModuleFlags(
                hostDiscovery = prefs.getBoolean("mod_host", true),
                portScanner = prefs.getBoolean("mod_ports", true),
                bannerGrab = prefs.getBoolean("mod_banner", true),
                sslChecker = prefs.getBoolean("mod_ssl", true),
                httpHeaders = prefs.getBoolean("mod_headers", true),
                dnsResolver = prefs.getBoolean("mod_dns", true),
                wifiFingerprint = prefs.getBoolean("mod_wifi", true),
                bluetoothScan = prefs.getBoolean("mod_ble", true),
                upnpDiscovery = prefs.getBoolean("mod_upnp", true),
                mdnsDiscovery = prefs.getBoolean("mod_mdns", true),
                routerAudit = prefs.getBoolean("mod_router", true),
                osFingerprint = prefs.getBoolean("mod_os", true),
                smbCheck = prefs.getBoolean("mod_smb", true),
                cveCorrelation = prefs.getBoolean("mod_cve", true),
                externalIntel = prefs.getBoolean("mod_intel", true)
            )
        )
    }

    fun saveSettings(settings: ScannerSettings, userId: String = "") {
        saveShodanApiKey(settings.shodanApiKey)
        saveCensysApiKey(settings.censysApiKey)
        saveUserGeminiApiKey(userId, settings.userGeminiApiKey)
        saveUserGeminiModel(userId, settings.userGeminiModel)
        prefs.edit()
            .putInt(KEY_TIMEOUT_MS, settings.timeoutMs)
            .putInt(KEY_CONCURRENCY, settings.maxConcurrency)
            .putInt(KEY_PORT_START, settings.portRangeStart)
            .putInt(KEY_PORT_END, settings.portRangeEnd)
            .putString(KEY_CUSTOM_PORTS, settings.customPorts.joinToString(","))
            .putBoolean(KEY_SCHEDULED_SCANS, settings.scheduledScansEnabled)
            .putInt(KEY_SCHEDULE_HOURS, settings.scheduledIntervalHours)
            .putString(KEY_SCHEDULE_PROFILE, settings.scheduledProfile.name)
            .putBoolean(KEY_SCHEDULE_WIFI_ONLY, settings.scheduledWifiOnly)
            .putBoolean(KEY_SCHEDULE_BATTERY_NOT_LOW, settings.scheduledBatteryNotLow)
            .putBoolean(KEY_SCHEDULE_REQUIRES_CHARGING, settings.scheduledRequiresCharging)
            .putBoolean(KEY_SCHEDULE_ALERT_NEW_DEVICE, settings.scheduledAlertOnNewDevice)
            .putBoolean(KEY_SOUND_PING, settings.soundPingEnabled)
            .putBoolean(KEY_HAPTICS, settings.hapticsEnabled)
            .putBoolean(KEY_AUTO_RUN_AI, settings.autoRunAi)
            .putInt(KEY_MAX_SUBNET_HOSTS, settings.maxSubnetHosts)
            .putInt(KEY_PORT_RETRIES, settings.portRetryCount)
            .putString(KEY_USER_AGENT, settings.userAgent)
            .putBoolean(KEY_USE_ROOT_MODE, settings.useRootMode)
            .putString(KEY_DNS_PROVIDER, settings.dnsProvider)
            .putInt(KEY_SPEEDTEST_MB, settings.speedTestPayloadMb)
            .putInt(KEY_WIFI_AUTOREFRESH, settings.wifiAutoRefreshSec)
            .putBoolean(KEY_ALERT_OPEN_WIFI, settings.alertOpenWifi)
            .putString(KEY_THEME, settings.themeMode.name)
            .putString(KEY_LANGUAGE, settings.language.name)
            .putString(KEY_LAST_TARGET, settings.lastTarget)
            .putBoolean("mod_host", settings.modules.hostDiscovery)
            .putBoolean("mod_ports", settings.modules.portScanner)
            .putBoolean("mod_banner", settings.modules.bannerGrab)
            .putBoolean("mod_ssl", settings.modules.sslChecker)
            .putBoolean("mod_headers", settings.modules.httpHeaders)
            .putBoolean("mod_dns", settings.modules.dnsResolver)
            .putBoolean("mod_wifi", settings.modules.wifiFingerprint)
            .putBoolean("mod_ble", settings.modules.bluetoothScan)
            .putBoolean("mod_upnp", settings.modules.upnpDiscovery)
            .putBoolean("mod_mdns", settings.modules.mdnsDiscovery)
            .putBoolean("mod_router", settings.modules.routerAudit)
            .putBoolean("mod_os", settings.modules.osFingerprint)
            .putBoolean("mod_smb", settings.modules.smbCheck)
            .putBoolean("mod_cve", settings.modules.cveCorrelation)
            .putBoolean("mod_intel", settings.modules.externalIntel)
            .apply()
    }

    fun saveLastWidgetSummary(target: String, score: Int, riskLevel: String) {
        prefs.edit()
            .putString("widget_target", target)
            .putInt("widget_score", score)
            .putString("widget_risk", riskLevel)
            .apply()
    }

    fun getLastWidgetSummary(): Triple<String, Int, String> {
        val target = prefs.getString("widget_target", "No scans yet") ?: "No scans yet"
        val score = prefs.getInt("widget_score", -1)
        val risk = prefs.getString("widget_risk", "--") ?: "--"
        return Triple(target, score, risk)
    }

    fun saveScheduledAuditTelemetry(telemetry: ScheduledAuditTelemetry) {
        prefs.edit()
            .putLong(KEY_TELEMETRY_LAST_RUN_MS, telemetry.lastRunTimestampMillis)
            .putString(KEY_TELEMETRY_TARGET, telemetry.lastTarget)
            .putString(KEY_TELEMETRY_PROFILE, telemetry.lastProfile)
            .putString(KEY_TELEMETRY_STATUS, telemetry.lastStatus)
            .putInt(KEY_TELEMETRY_SCORE, telemetry.lastThreatScore)
            .putInt(KEY_TELEMETRY_DELTA, telemetry.scoreDelta)
            .putInt(KEY_TELEMETRY_NEW_DEVS, telemetry.newDeviceCount)
            .putInt(KEY_TELEMETRY_NEW_PORTS, telemetry.newOpenPortsCount)
            .putString(KEY_TELEMETRY_SOURCE, telemetry.triggerSource)
            .apply()
    }

    fun loadScheduledAuditTelemetry(): ScheduledAuditTelemetry = ScheduledAuditTelemetry(
        lastRunTimestampMillis = prefs.getLong(KEY_TELEMETRY_LAST_RUN_MS, 0L),
        lastTarget = prefs.getString(KEY_TELEMETRY_TARGET, "").orEmpty(),
        lastProfile = prefs.getString(KEY_TELEMETRY_PROFILE, "").orEmpty(),
        lastStatus = prefs.getString(KEY_TELEMETRY_STATUS, "IDLE").orEmpty(),
        lastThreatScore = prefs.getInt(KEY_TELEMETRY_SCORE, -1),
        scoreDelta = prefs.getInt(KEY_TELEMETRY_DELTA, 0),
        newDeviceCount = prefs.getInt(KEY_TELEMETRY_NEW_DEVS, 0),
        newOpenPortsCount = prefs.getInt(KEY_TELEMETRY_NEW_PORTS, 0),
        triggerSource = prefs.getString(KEY_TELEMETRY_SOURCE, "").orEmpty()
    )

    fun clearDevicePresenceCache() {
        appContext.getSharedPreferences("netguard_device_presence", Context.MODE_PRIVATE)
            .edit()
            .clear()
            .apply()
    }

    private companion object {
        const val PREFS_NAME = "netguard_secure_prefs"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "netguard_master_aes_key"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_SHODAN_ENC = "shodan_key_enc"
        const val KEY_CENSYS_ENC = "censys_key_enc"
        const val KEY_GEMINI_ENC = "gemini_user_key_enc"
        const val KEY_GEMINI_MODEL = "gemini_user_model"
        const val KEY_TIMEOUT_MS = "timeout_ms"
        const val KEY_CONCURRENCY = "max_concurrency"
        const val KEY_PORT_START = "port_start"
        const val KEY_PORT_END = "port_end"
        const val KEY_CUSTOM_PORTS = "custom_ports"
        const val KEY_SCHEDULED_SCANS = "scheduled_scans"
        const val KEY_SCHEDULE_HOURS = "schedule_hours"
        const val KEY_SCHEDULE_PROFILE = "schedule_profile"
        const val KEY_SCHEDULE_WIFI_ONLY = "schedule_wifi_only"
        const val KEY_SCHEDULE_BATTERY_NOT_LOW = "schedule_battery_not_low"
        const val KEY_SCHEDULE_REQUIRES_CHARGING = "schedule_requires_charging"
        const val KEY_SCHEDULE_ALERT_NEW_DEVICE = "schedule_alert_new_device"
        const val KEY_TELEMETRY_LAST_RUN_MS = "wm_telemetry_last_run_ms"
        const val KEY_TELEMETRY_TARGET = "wm_telemetry_target"
        const val KEY_TELEMETRY_PROFILE = "wm_telemetry_profile"
        const val KEY_TELEMETRY_STATUS = "wm_telemetry_status"
        const val KEY_TELEMETRY_SCORE = "wm_telemetry_score"
        const val KEY_TELEMETRY_DELTA = "wm_telemetry_delta"
        const val KEY_TELEMETRY_NEW_DEVS = "wm_telemetry_new_devs"
        const val KEY_TELEMETRY_NEW_PORTS = "wm_telemetry_new_ports"
        const val KEY_TELEMETRY_SOURCE = "wm_telemetry_source"
        const val KEY_SOUND_PING = "sound_ping"
        const val KEY_HAPTICS = "haptics"
        const val KEY_AUTO_RUN_AI = "auto_run_ai"
        const val KEY_MAX_SUBNET_HOSTS = "max_subnet_hosts"
        const val KEY_PORT_RETRIES = "port_retries"
        const val KEY_USER_AGENT = "user_agent"
        const val KEY_USE_ROOT_MODE = "use_root_mode"
        const val KEY_DNS_PROVIDER = "dns_provider"
        const val KEY_SPEEDTEST_MB = "speedtest_payload_mb"
        const val KEY_WIFI_AUTOREFRESH = "wifi_autorefresh_sec"
        const val KEY_ALERT_OPEN_WIFI = "alert_open_wifi"
        const val KEY_THEME = "theme_mode"
        const val KEY_LANGUAGE = "app_language"
        const val KEY_LAST_TARGET = "last_target"
    }
}
