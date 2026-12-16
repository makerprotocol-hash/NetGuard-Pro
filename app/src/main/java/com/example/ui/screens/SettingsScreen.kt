package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Psychology
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SettingsEthernet
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.BuildConfig
import com.example.auth.signOut
import com.example.model.AppLanguage
import com.example.model.ScanProfile
import com.example.model.ScannerSettings
import com.example.model.ScheduledWorkStatusUi
import com.example.scanner.SpeedTestEngine
import com.example.security.PermissionHelper
import com.example.security.RootProbeResult
import com.example.security.SecurePrefsManager
import com.example.ui.AppStrings
import com.example.ui.GeminiKeyVerificationState
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.ThemeMode
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    strings: AppStrings,
    settings: ScannerSettings,
    userEmail: String,
    cveCount: Int,
    isSyncingCves: Boolean,
    rootProbe: RootProbeResult? = null,
    workStatus: ScheduledWorkStatusUi = ScheduledWorkStatusUi(),
    geminiKeyVerification: GeminiKeyVerificationState = GeminiKeyVerificationState.Idle,
    onUpdateSettings: (ScannerSettings) -> Unit,
    onSyncCveFeed: () -> Unit,
    onToggleRootMode: (Boolean) -> Unit = {},
    onRunScheduledAuditNow: () -> Unit = {},
    onSaveAndVerifyGeminiKey: (String, String) -> Unit = { key, model ->
        onUpdateSettings(
            settings.copy(
                userGeminiApiKey = key.trim(),
                userGeminiModel = model.trim().ifBlank { "AUTO" }
            )
        )
    },
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }

    var permissionStatus by remember { mutableStateOf(PermissionHelper.checkStatus(context)) }
    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        permissionStatus = PermissionHelper.checkStatus(context)
    }
    val bgLocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        permissionStatus = PermissionHelper.checkStatus(context)
    }
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                permissionStatus = PermissionHelper.checkStatus(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    var startPortText by remember(settings.portRangeStart) { mutableStateOf(settings.portRangeStart.toString()) }
    var endPortText by remember(settings.portRangeEnd) { mutableStateOf(settings.portRangeEnd.toString()) }
    var newPortText by remember { mutableStateOf("") }
    var showCsvDialog by remember { mutableStateOf(false) }
    var csvInputText by remember { mutableStateOf("") }
    var shodanKey by remember(settings.shodanApiKey) { mutableStateOf(settings.shodanApiKey) }
    var censysKey by remember(settings.censysApiKey) { mutableStateOf(settings.censysApiKey) }
    var geminiKey by remember(settings.userGeminiApiKey) { mutableStateOf(settings.userGeminiApiKey) }
    var geminiModel by remember(settings.userGeminiModel) { mutableStateOf(settings.userGeminiModel) }
    var showShodan by remember { mutableStateOf(false) }
    var showCensys by remember { mutableStateOf(false) }
    var showGemini by remember { mutableStateOf(false) }
    var showPrivacyDialog by remember { mutableStateOf(false) }

    Box(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier.widthIn(max = 680.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Text(
                text = strings.settingsTitle,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )

            // Account Card
            SettingsSectionCard(
                title = "Cloud Identity & Sync",
                icon = Icons.Default.Security
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = userEmail.ifBlank { "Authenticated Google Account" },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Multi-device Firestore history sync active",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    OutlinedButton(
                        onClick = { signOut(credentialManager, scope) },
                        modifier = Modifier.testTag("sign_out_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.Logout,
                            contentDescription = null,
                            tint = RiskCriticalRed,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(strings.signOut, color = RiskCriticalRed)
                    }
                }
            }

            // Permissions & Hardware Access Card
            SettingsSectionCard(
                title = "Permissions & Hardware Access",
                icon = Icons.Default.Security
            ) {
                PermissionStatusRow("Precise Location (Wi-Fi SSID/BSSID)", permissionStatus.locationGranted)
                PermissionStatusRow("Background Location (Allow all the time)", permissionStatus.backgroundLocationGranted, optionalLabel = "RECOMMENDED")
                PermissionStatusRow("Nearby Wi-Fi Devices (Android 13+)", permissionStatus.nearbyWifiGranted)
                PermissionStatusRow("Bluetooth Scan & Connect (BLE)", permissionStatus.bluetoothGranted)
                PermissionStatusRow("Notifications (Foreground & Threat Alerts)", permissionStatus.notificationsGranted)
                PermissionStatusRow("Device Location Services (GPS)", permissionStatus.locationServicesEnabled)
                PermissionStatusRow("Unrestricted Battery (Prevent BG kills)", permissionStatus.batteryOptimizationIgnored, optionalLabel = "RECOMMENDED")
                PermissionStatusRow("Wi-Fi Radio Enabled", permissionStatus.wifiEnabled, optionalLabel = "OFF")

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (!permissionStatus.allPermissionsGranted) {
                        Button(
                            onClick = { permLauncher.launch(PermissionHelper.requiredRuntimePermissions()) },
                            modifier = Modifier.testTag("settings_grant_permissions_button")
                        ) {
                            Text("Grant All")
                        }
                    }
                    val bgPerm = PermissionHelper.backgroundLocationPermissionOrNull()
                    if (permissionStatus.locationGranted && !permissionStatus.backgroundLocationGranted && bgPerm != null) {
                        OutlinedButton(
                            onClick = { bgLocLauncher.launch(bgPerm) },
                            modifier = Modifier.testTag("settings_background_location_button")
                        ) {
                            Text("Background Location")
                        }
                    }
                    if (!permissionStatus.batteryOptimizationIgnored) {
                        OutlinedButton(
                            onClick = { PermissionHelper.requestIgnoreBatteryOptimizations(context) },
                            modifier = Modifier.testTag("settings_battery_unrestricted_button")
                        ) {
                            Text("Unrestricted Battery")
                        }
                    }
                    OutlinedButton(
                        onClick = { PermissionHelper.openAppSettings(context) },
                        modifier = Modifier.testTag("settings_app_permissions_button")
                    ) {
                        Text("App Settings")
                    }
                    if (!permissionStatus.locationServicesEnabled) {
                        OutlinedButton(
                            onClick = { PermissionHelper.openLocationSettings(context) },
                            modifier = Modifier.testTag("settings_location_gps_button")
                        ) {
                            Text("Location Settings")
                        }
                    }
                }
            }

            // Root Superuser Mode Card
            SettingsSectionCard(
                title = "Root Superuser Mode (Full Potential)",
                icon = Icons.Default.AdminPanelSettings
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 12.dp)
                    ) {
                        Text(
                            text = "Use Root (su) Kernel Telemetry",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Unlocks /proc/net/arp + ip neigh MAC hardware tables, raw ICMP ping TTL fingerprinting, and kernel socket stats.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = settings.useRootMode,
                        onCheckedChange = onToggleRootMode,
                        modifier = Modifier.testTag("root_mode_switch")
                    )
                }

                if (rootProbe != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = rootProbe.note,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (rootProbe.rootGranted) RiskLowGreen else RiskHighOrange,
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 8.dp)
                        )
                        if (rootProbe.rootGranted) {
                            Text(
                                text = "UID=0",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = RiskLowGreen,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                OutlinedButton(
                    onClick = { onToggleRootMode(true) },
                    modifier = Modifier.testTag("test_root_button")
                ) {
                    Text(if (settings.useRootMode) "Re-Verify Root (su)" else "Test & Enable Root (su)")
                }
            }

            // Scan Options
            SettingsSectionCard(
                title = "Scanner Engine Parameters",
                icon = Icons.Default.SettingsEthernet
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = startPortText,
                        onValueChange = { raw ->
                            val clean = raw.filter { it.isDigit() }.take(5)
                            startPortText = clean
                            val parsed = clean.toIntOrNull()?.coerceIn(1, 65535)
                            if (parsed != null && parsed <= settings.portRangeEnd) {
                                onUpdateSettings(settings.copy(portRangeStart = parsed))
                            }
                        },
                        label = { Text("Port Start") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = endPortText,
                        onValueChange = { raw ->
                            val clean = raw.filter { it.isDigit() }.take(5)
                            endPortText = clean
                            val parsed = clean.toIntOrNull()?.coerceIn(1, 65535)
                            if (parsed != null && parsed >= settings.portRangeStart) {
                                onUpdateSettings(settings.copy(portRangeEnd = parsed))
                            }
                        },
                        label = { Text("Port End") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }

                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Socket Timeout: ${settings.timeoutMs} ms",
                    style = MaterialTheme.typography.bodySmall,
                    color = ElectricCyan
                )
                Slider(
                    value = settings.timeoutMs.toFloat(),
                    onValueChange = { v ->
                        val rounded = ((v / 50f).roundToInt() * 50).coerceIn(200, 3000)
                        onUpdateSettings(settings.copy(timeoutMs = rounded))
                    },
                    valueRange = 200f..3000f
                )

                Text(
                    text = "Max Concurrent Connections: ${settings.maxConcurrency}",
                    style = MaterialTheme.typography.bodySmall,
                    color = ElectricCyan
                )
                Slider(
                    value = settings.maxConcurrency.toFloat(),
                    onValueChange = { v ->
                        val rounded = ((v / 10f).roundToInt() * 10).coerceIn(10, 300)
                        onUpdateSettings(settings.copy(maxConcurrency = rounded))
                    },
                    valueRange = 10f..300f
                )

                Text(
                    text = "CIDR Max Live Hosts Sweep: ${settings.maxSubnetHosts}",
                    style = MaterialTheme.typography.bodySmall,
                    color = ElectricCyan
                )
                Slider(
                    value = settings.maxSubnetHosts.toFloat(),
                    onValueChange = { v ->
                        val rounded = ((v / 8f).roundToInt() * 8).coerceIn(8, 254)
                        onUpdateSettings(settings.copy(maxSubnetHosts = rounded))
                    },
                    valueRange = 8f..254f
                )

                Text("Filtered Port Retries", style = MaterialTheme.typography.labelLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(0, 1, 2).forEach { retries ->
                        FilterChip(
                            selected = settings.portRetryCount == retries,
                            onClick = { onUpdateSettings(settings.copy(portRetryCount = retries)) },
                            label = { Text(if (retries == 0) "0 (Fast)" else "$retries Retry") }
                        )
                    }
                }

                Text("HTTP Probe User-Agent", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(
                        "NetGuardPro/1.0" to "NetGuardPro",
                        "Mozilla/5.0 (Linux; Android 14) Mobile" to "Android Mobile",
                        "curl/8.5.0" to "curl/8.5"
                    ).forEach { (ua, label) ->
                        FilterChip(
                            selected = settings.userAgent == ua,
                            onClick = { onUpdateSettings(settings.copy(userAgent = ua)) },
                            label = { Text(label) }
                        )
                    }
                }

                Text("Quick Scanner Engine Presets", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(onClick = {
                        onUpdateSettings(settings.copy(timeoutMs = 1500, maxConcurrency = 25, portRetryCount = 1, maxSubnetHosts = 32))
                    }) {
                        Text("Stealth / Low-Noise")
                    }
                    OutlinedButton(onClick = {
                        onUpdateSettings(settings.copy(timeoutMs = 700, maxConcurrency = 100, portRetryCount = 0, maxSubnetHosts = 64))
                    }) {
                        Text("Balanced Default")
                    }
                    OutlinedButton(onClick = {
                        onUpdateSettings(settings.copy(timeoutMs = 450, maxConcurrency = 220, portRetryCount = 0, maxSubnetHosts = 254))
                    }) {
                        Text("Turbo LAN Audit")
                    }
                }

                ModuleSwitchRow(
                    label = "Auto-Run NetGuard Pro AI Analyst after Scan",
                    checked = settings.autoRunAi,
                    onCheckedChange = { onUpdateSettings(settings.copy(autoRunAi = it)) }
                )
            }

            // Speed Test, Wi-Fi Spectrum & DNS Options
            SettingsSectionCard(
                title = "Speed Test, Wi-Fi Scanner & DNS Options",
                icon = Icons.Default.SettingsEthernet
            ) {
                Text("DoH DNS Resolver Provider", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf("Cloudflare (1.1.1.1)", "Google (8.8.8.8)", "Quad9 (9.9.9.9)").forEach { prov ->
                        FilterChip(
                            selected = settings.dnsProvider == prov,
                            onClick = { onUpdateSettings(settings.copy(dnsProvider = prov)) },
                            label = { Text(prov) }
                        )
                    }
                }

                Text("Speed Test Payload Size", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(5 to "Fast (5 MB)", 10 to "Standard (10 MB)", 25 to "Deep (25 MB)").forEach { (mb, label) ->
                        FilterChip(
                            selected = settings.speedTestPayloadMb == mb,
                            onClick = { onUpdateSettings(settings.copy(speedTestPayloadMb = mb)) },
                            label = { Text(label) }
                        )
                    }
                }

                Text("Wi-Fi Spectrum Auto-Refresh", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(0 to "Manual", 10 to "Every 10s", 20 to "Every 20s", 30 to "Every 30s").forEach { (sec, label) ->
                        FilterChip(
                            selected = settings.wifiAutoRefreshSec == sec,
                            onClick = { onUpdateSettings(settings.copy(wifiAutoRefreshSec = sec)) },
                            label = { Text(label) }
                        )
                    }
                }

                ModuleSwitchRow(
                    label = "Flag Unsecured Open / WEP Wi-Fi Warnings",
                    checked = settings.alertOpenWifi,
                    onCheckedChange = { onUpdateSettings(settings.copy(alertOpenWifi = it)) }
                )

                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(onClick = {
                        SecurePrefsManager(context).clearDevicePresenceCache()
                        SpeedTestEngine.clearHistory(context)
                    }) {
                        Text("Clear Speed & Presence Cache")
                    }
                    OutlinedButton(onClick = {
                        onUpdateSettings(
                            ScannerSettings(
                                shodanApiKey = settings.shodanApiKey,
                                censysApiKey = settings.censysApiKey,
                                userGeminiApiKey = settings.userGeminiApiKey,
                                userGeminiModel = settings.userGeminiModel
                            )
                        )
                    }) {
                        Text("Reset Defaults")
                    }
                }
            }

            // Custom Port List Editor
            SettingsSectionCard(
                title = "Custom Port List (${settings.customPorts.size} ports)",
                icon = Icons.Default.SettingsEthernet
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newPortText,
                        onValueChange = { newPortText = it.filter { c -> c.isDigit() }.take(5) },
                        label = { Text("Add port (1-65535)") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            val port = newPortText.toIntOrNull()
                            if (port != null && port in 1..65535) {
                                val updated = (settings.customPorts + port).distinct().sorted()
                                onUpdateSettings(settings.copy(customPorts = updated))
                                newPortText = ""
                            }
                        },
                        modifier = Modifier.testTag("add_custom_port_button")
                    ) {
                        Icon(Icons.Default.Add, contentDescription = "Add port")
                    }
                    OutlinedButton(
                        onClick = { showCsvDialog = true },
                        modifier = Modifier.testTag("import_csv_ports_button")
                    ) {
                        Icon(Icons.Default.UploadFile, contentDescription = "Import CSV", modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("CSV")
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(
                        "web" to ("+ Web Stack" to listOf(80, 443, 8000, 8080, 8443)),
                        "db" to ("+ Databases" to listOf(1433, 1521, 3306, 5432, 6379, 27017)),
                        "admin" to ("+ Remote Admin" to listOf(22, 23, 3389, 5900, 5985)),
                        "mail" to ("+ Mail" to listOf(25, 110, 143, 465, 587, 993, 995))
                    ).forEach { (key, pair) ->
                        val (label, groupPorts) = pair
                        FilterChip(
                            selected = groupPorts.all { it in settings.customPorts },
                            onClick = {
                                val merged = (settings.customPorts + groupPorts).distinct().sorted()
                                onUpdateSettings(settings.copy(customPorts = merged))
                            },
                            label = { Text(label) },
                            modifier = Modifier.testTag("port_preset_$key")
                        )
                    }
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    settings.customPorts.forEach { port ->
                        InputChip(
                            selected = true,
                            onClick = {
                                onUpdateSettings(
                                    settings.copy(customPorts = settings.customPorts.filterNot { it == port })
                                )
                            },
                            label = {
                                Text(
                                    text = "$port",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                                )
                            },
                            trailingIcon = {
                                Icon(
                                    imageVector = Icons.Default.Close,
                                    contentDescription = "Remove port $port",
                                    modifier = Modifier.size(14.dp)
                                )
                            }
                        )
                    }
                }
            }

            // Scanner Modules Toggles
            SettingsSectionCard(
                title = "Scanner Modules",
                icon = Icons.Default.Security
            ) {
                val m = settings.modules
                val items = listOf(
                    Triple("Host Discovery (CIDR / ARP)", m.hostDiscovery) { v: Boolean -> m.copy(hostDiscovery = v) },
                    Triple("TCP Port Scanner", m.portScanner) { v: Boolean -> m.copy(portScanner = v) },
                    Triple("Service Fingerprinting & Banner Grab", m.bannerGrab) { v: Boolean -> m.copy(bannerGrab = v) },
                    Triple("SSL/TLS & Certificate Transparency", m.sslChecker) { v: Boolean -> m.copy(sslChecker = v) },
                    Triple("HTTP Security Headers Audit", m.httpHeaders) { v: Boolean -> m.copy(httpHeaders = v) },
                    Triple("DNS & DNSSEC / DoH Verification", m.dnsResolver) { v: Boolean -> m.copy(dnsResolver = v) },
                    Triple("Wi-Fi Fingerprinting", m.wifiFingerprint) { v: Boolean -> m.copy(wifiFingerprint = v) },
                    Triple("Bluetooth / BLE Recon", m.bluetoothScan) { v: Boolean -> m.copy(bluetoothScan = v) },
                    Triple("UPnP / SSDP Discovery", m.upnpDiscovery) { v: Boolean -> m.copy(upnpDiscovery = v) },
                    Triple("mDNS / Bonjour Discovery", m.mdnsDiscovery) { v: Boolean -> m.copy(mdnsDiscovery = v) },
                    Triple("Router Security Audit", m.routerAudit) { v: Boolean -> m.copy(routerAudit = v) },
                    Triple("OS Fingerprinting", m.osFingerprint) { v: Boolean -> m.copy(osFingerprint = v) },
                    Triple("SMBv1 Exposure Probe", m.smbCheck) { v: Boolean -> m.copy(smbCheck = v) },
                    Triple("Local CVE Correlation", m.cveCorrelation) { v: Boolean -> m.copy(cveCorrelation = v) },
                    Triple("Shodan / Censys Public Intel", m.externalIntel) { v: Boolean -> m.copy(externalIntel = v) }
                )
                items.forEachIndexed { idx, (label, checked, updater) ->
                    ModuleSwitchRow(
                        label = label,
                        checked = checked,
                        onCheckedChange = { newVal ->
                            onUpdateSettings(settings.copy(modules = updater(newVal)))
                        }
                    )
                    if (idx < items.lastIndex) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }

            // Personal AI Engine (User's Own Gemini Key)
            SettingsSectionCard(
                title = "Personal AI Engine (Your Own Gemini Key)",
                icon = Icons.Default.Psychology
            ) {
                val personalActive = settings.userGeminiApiKey.isNotBlank()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (personalActive) "ACTIVE: PERSONAL GEMINI KEY" else "ACTIVE: BUILT-IN FIREBASE AI",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = if (personalActive) RiskLowGreen else ElectricCyan,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.testTag("gemini_engine_mode_badge")
                    )
                    TextButton(
                        onClick = {
                            runCatching {
                                context.startActivity(
                                    Intent(Intent.ACTION_VIEW, Uri.parse("https://ai.google.dev/gemini-api/docs/api-key"))
                                )
                            }
                        },
                        modifier = Modifier.testTag("open_gemini_apikey_docs_button")
                    ) {
                        Text("Get Free Key")
                    }
                }
                Text(
                    text = "Each signed-in account can use its own personal Gemini API key (encrypted per user with AndroidKeyStore AES-256-GCM). Leave blank to use the built-in cloud AI engine.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = geminiKey,
                    onValueChange = { geminiKey = it },
                    label = { Text("Your Gemini API Key (optional)") },
                    placeholder = { Text("AIza...") },
                    singleLine = true,
                    visualTransformation = if (showGemini) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showGemini = !showGemini }) {
                            Icon(
                                imageVector = if (showGemini) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Toggle Gemini API key visibility"
                            )
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("gemini_api_key_input")
                )
                OutlinedTextField(
                    value = geminiModel,
                    onValueChange = { geminiModel = it },
                    label = { Text("Preferred Gemini Model (AUTO recommended)") },
                    placeholder = { Text("AUTO") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("gemini_model_input")
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    FilterChip(
                        selected = geminiModel.equals("AUTO", ignoreCase = true) || geminiModel.isBlank(),
                        onClick = { geminiModel = "AUTO" },
                        label = { Text("AUTO (Best Flash)") }
                    )
                    Spacer(Modifier.weight(1f))
                    OutlinedButton(
                        onClick = {
                            geminiKey = ""
                            geminiModel = "AUTO"
                            onSaveAndVerifyGeminiKey("", "AUTO")
                        },
                        enabled = geminiKey.isNotBlank() || personalActive,
                        modifier = Modifier.testTag("clear_gemini_key_button")
                    ) {
                        Text("Clear")
                    }
                    Button(
                        onClick = {
                            onSaveAndVerifyGeminiKey(geminiKey.trim(), geminiModel.trim().ifBlank { "AUTO" })
                        },
                        enabled = geminiKeyVerification !is GeminiKeyVerificationState.Verifying,
                        modifier = Modifier.testTag("save_gemini_key_button")
                    ) {
                        if (geminiKeyVerification is GeminiKeyVerificationState.Verifying) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(6.dp))
                        }
                        Text("Verify & Save")
                    }
                }
                when (geminiKeyVerification) {
                    is GeminiKeyVerificationState.Verified -> {
                        Text(
                            text = "Connected cleanly using ${geminiKeyVerification.resolvedModel}",
                            style = MaterialTheme.typography.bodySmall,
                            color = RiskLowGreen,
                            modifier = Modifier.testTag("gemini_key_status_text")
                        )
                    }
                    is GeminiKeyVerificationState.Cleared -> {
                        Text(
                            text = "Personal key cleared. Built-in Firebase AI Logic is active.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ElectricCyan,
                            modifier = Modifier.testTag("gemini_key_status_text")
                        )
                    }
                    is GeminiKeyVerificationState.Failed -> {
                        Text(
                            text = geminiKeyVerification.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = RiskHighOrange,
                            modifier = Modifier.testTag("gemini_key_status_text")
                        )
                    }
                    else -> Unit
                }
            }

            // Encrypted External API Keys
            SettingsSectionCard(
                title = "Threat Intelligence API Keys (AES-256-GCM)",
                icon = Icons.Default.Key
            ) {
                Text(
                    text = "Keys are encrypted using AndroidKeyStore hardware-backed AES-256-GCM.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = shodanKey,
                    onValueChange = { shodanKey = it },
                    label = { Text("Shodan API Key (optional)") },
                    singleLine = true,
                    visualTransformation = if (showShodan) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showShodan = !showShodan }) {
                            Icon(
                                imageVector = if (showShodan) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Toggle Shodan key visibility"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = censysKey,
                    onValueChange = { censysKey = it },
                    label = { Text("Censys Token (id:secret or Bearer)") },
                    singleLine = true,
                    visualTransformation = if (showCensys) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showCensys = !showCensys }) {
                            Icon(
                                imageVector = if (showCensys) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Toggle Censys key visibility"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        onUpdateSettings(
                            settings.copy(
                                shodanApiKey = shodanKey.trim(),
                                censysApiKey = censysKey.trim()
                            )
                        )
                    },
                    modifier = Modifier
                        .align(Alignment.End)
                        .testTag("save_api_keys_button")
                ) {
                    Text("Save Encrypted Keys")
                }
            }

            // CVE Sync & Scheduled Scans & Alerts
            SettingsSectionCard(
                title = "Automation, Alerts & CVE Feed",
                icon = Icons.Default.NotificationsActive
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Local CVE & CISA KEV Database", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                        Text("$cveCount vulnerability signatures indexed", style = MaterialTheme.typography.bodySmall, color = ElectricCyan)
                    }
                    OutlinedButton(
                        onClick = onSyncCveFeed,
                        enabled = !isSyncingCves,
                        modifier = Modifier.testTag("sync_cve_button")
                    ) {
                        if (isSyncingCves) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Default.CloudSync, contentDescription = null, modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text("Sync KEV")
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "WorkManager Autonomous Watchdog",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        val telemetry = workStatus.telemetry
                        val lastTxt = if (telemetry.lastRunTimestampMillis > 0L) {
                            val fmt = remember { SimpleDateFormat("MMM d HH:mm", Locale.getDefault()) }
                            "Last: ${fmt.format(Date(telemetry.lastRunTimestampMillis))} (${telemetry.lastStatus})"
                        } else {
                            "Automated background LAN & port drift audits"
                        }
                        Text(
                            text = lastTxt,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = workStatus.workerStateLabel,
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = if (workStatus.enabled || workStatus.isRunningNow) RiskLowGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.testTag("watchdog_state_badge")
                    )
                }

                ModuleSwitchRow(
                    label = "Scheduled Background Scans & Threat Alerts",
                    checked = settings.scheduledScansEnabled,
                    onCheckedChange = { enabled ->
                        onUpdateSettings(settings.copy(scheduledScansEnabled = enabled))
                    },
                    switchTag = "scheduled_scans_switch"
                )

                if (settings.scheduledScansEnabled) {
                    Text("Audit Frequency", style = MaterialTheme.typography.labelLarge)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(6 to "Every 6h", 12 to "Every 12h", 24 to "Every 24h", 168 to "Weekly").forEach { (hours, label) ->
                            FilterChip(
                                selected = settings.scheduledIntervalHours == hours,
                                onClick = { onUpdateSettings(settings.copy(scheduledIntervalHours = hours)) },
                                label = { Text(label) },
                                modifier = Modifier.testTag("schedule_interval_${hours}h")
                            )
                        }
                    }

                    Text("Scheduled Audit Profile", style = MaterialTheme.typography.labelLarge)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            ScanProfile.QUICK,
                            ScanProfile.STANDARD,
                            ScanProfile.ROUTER,
                            ScanProfile.IOT_DEVICE
                        ).forEach { profile ->
                            FilterChip(
                                selected = settings.scheduledProfile == profile,
                                onClick = { onUpdateSettings(settings.copy(scheduledProfile = profile)) },
                                label = { Text(profile.label) },
                                modifier = Modifier.testTag("schedule_profile_${profile.name}")
                            )
                        }
                    }

                    ModuleSwitchRow(
                        label = "Require Unmetered Wi-Fi Network",
                        checked = settings.scheduledWifiOnly,
                        onCheckedChange = { onUpdateSettings(settings.copy(scheduledWifiOnly = it)) },
                        switchTag = "schedule_wifi_only_switch"
                    )
                    ModuleSwitchRow(
                        label = "Skip When Battery Is Low",
                        checked = settings.scheduledBatteryNotLow,
                        onCheckedChange = { onUpdateSettings(settings.copy(scheduledBatteryNotLow = it)) },
                        switchTag = "schedule_battery_switch"
                    )
                    ModuleSwitchRow(
                        label = "Require Device Charging",
                        checked = settings.scheduledRequiresCharging,
                        onCheckedChange = { onUpdateSettings(settings.copy(scheduledRequiresCharging = it)) },
                        switchTag = "schedule_charging_switch"
                    )
                    ModuleSwitchRow(
                        label = "Alert on New / Rogue LAN Devices",
                        checked = settings.scheduledAlertOnNewDevice,
                        onCheckedChange = { onUpdateSettings(settings.copy(scheduledAlertOnNewDevice = it)) },
                        switchTag = "schedule_new_device_switch"
                    )
                }

                OutlinedButton(
                    onClick = onRunScheduledAuditNow,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("run_watchdog_now_button")
                ) {
                    Text("Run WorkManager Watchdog Now")
                }

                ModuleSwitchRow(
                    label = "Audio Ping on Open Port Discovery",
                    checked = settings.soundPingEnabled,
                    onCheckedChange = { onUpdateSettings(settings.copy(soundPingEnabled = it)) }
                )

                ModuleSwitchRow(
                    label = "Haptic Feedback on Scan Events",
                    checked = settings.hapticsEnabled,
                    onCheckedChange = { onUpdateSettings(settings.copy(hapticsEnabled = it)) }
                )
            }

            // Theme & Language
            SettingsSectionCard(
                title = "Appearance & Language",
                icon = Icons.Default.Palette
            ) {
                Text("Theme Mode", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = settings.themeMode == mode,
                            onClick = { onUpdateSettings(settings.copy(themeMode = mode)) },
                            label = { Text(mode.name.lowercase().replaceFirstChar { it.uppercase() }) }
                        )
                    }
                }

                Text("Language", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AppLanguage.entries.forEach { lang ->
                        FilterChip(
                            selected = settings.language == lang,
                            onClick = { onUpdateSettings(settings.copy(language = lang)) },
                            label = { Text(lang.label) }
                        )
                    }
                }
            }

            // About & Privacy Policy
            SettingsSectionCard(
                title = "About NetGuard Pro",
                icon = Icons.Default.Info
            ) {
                Text("NetGuard Pro v${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text(
                    text = strings.attribution,
                    style = MaterialTheme.typography.bodySmall,
                    color = ElectricCyan
                )
                Text(
                    text = "Only scan networks and hosts you own or have explicit written authorization to audit.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = { showPrivacyDialog = true },
                    modifier = Modifier.testTag("privacy_policy_button")
                ) {
                    Text("Privacy Policy & Security Architecture")
                }
            }

            Spacer(Modifier.height(20.dp))
        }
    }

    if (showCsvDialog) {
        AlertDialog(
            onDismissRequest = { showCsvDialog = false },
            title = { Text("Import Custom Ports (CSV)") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Paste comma, space, or newline-separated TCP ports (1-65535).",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = csvInputText,
                        onValueChange = { csvInputText = it },
                        placeholder = { Text("22, 80, 443, 8080, 8443") },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    val imported = csvInputText.split(",", ";", " ", "\n", "\t")
                        .mapNotNull { it.trim().toIntOrNull() }
                        .filter { it in 1..65535 }
                    if (imported.isNotEmpty()) {
                        val merged = (settings.customPorts + imported).distinct().sorted()
                        onUpdateSettings(settings.copy(customPorts = merged))
                    }
                    csvInputText = ""
                    showCsvDialog = false
                }) {
                    Text("Import")
                }
            },
            dismissButton = {
                TextButton(onClick = { showCsvDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showPrivacyDialog) {
        AlertDialog(
            onDismissRequest = { showPrivacyDialog = false },
            title = { Text("Privacy Policy & Data Handling") },
            text = {
                Text(
                    text = "NetGuard Pro stores scan history locally in Room and syncs exclusively to your authenticated Firebase user collection protected by zero-trust Firestore Security Rules and Firebase App Check. Optional personal Gemini, Shodan, and Censys keys are encrypted per user at rest with hardware-backed AndroidKeyStore AES-256-GCM and transmitted solely to their respective API endpoints.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                TextButton(onClick = { showPrivacyDialog = false }) {
                    Text("Close")
                }
            }
        )
    }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            content()
        }
    }
}

@Composable
private fun ModuleSwitchRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    switchTag: String? = null
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp)
        )
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = if (switchTag != null) Modifier.testTag(switchTag) else Modifier
        )
    }
}

@Composable
private fun PermissionStatusRow(
    label: String,
    granted: Boolean,
    optionalLabel: String = "REQUIRED"
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier
                .weight(1f)
                .padding(end = 8.dp)
        )
        Text(
            text = if (granted) "GRANTED" else optionalLabel,
            style = MaterialTheme.typography.labelSmall,
            color = if (granted) RiskLowGreen else RiskHighOrange,
            fontWeight = FontWeight.Bold
        )
    }
}
