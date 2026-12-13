package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScheduledWorkStatusUi
import com.example.scanner.NetworkToolsRunner
import com.example.security.IntegrityReport
import com.example.security.PermissionHelper
import com.example.ui.AppStrings
import com.example.ui.ScanExecutionState
import com.example.ui.ScanHistoryItem
import com.example.ui.components.DashboardKpiGrid
import com.example.ui.components.ExecutiveSecurityHeroCard
import com.example.ui.components.RadarCanvas
import com.example.ui.components.RiskLevelBadge
import com.example.ui.components.RiskTrendSparklineCard
import com.example.ui.components.riskColorForScore
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import kotlinx.coroutines.launch

internal fun validateScanTarget(raw: String): String? {
    val cleaned = raw.trim()
    if (cleaned.isBlank()) return "Enter an IPv4 address, CIDR subnet (e.g. 192.168.1.0/24), or hostname"
    if (cleaned.any { it.isWhitespace() || it.isISOControl() }) {
        return "Target cannot contain spaces or control characters"
    }
    if (cleaned.contains("/")) {
        val normalized = cleaned.removePrefix("https://").removePrefix("http://")
        if (!cleaned.startsWith("http", ignoreCase = true)) {
            val parts = normalized.split("/")
            if (parts.size != 2) return "Invalid CIDR format (expected ip/prefix)"
            val prefix = parts[1].toIntOrNull()
            if (prefix == null || prefix !in 0..32) return "CIDR prefix must be between 0 and 32"
            val octets = parts[0].split(".")
            if (octets.size != 4 || octets.any { it.toIntOrNull() !in 0..255 }) {
                return "Invalid IPv4 network address in CIDR"
            }
        }
    }
    val hostOnly = cleaned.removePrefix("https://").removePrefix("http://")
        .substringBefore("/").substringBefore(":")
    if (hostOnly.isBlank()) return "Enter a valid host or IP"
    if (hostOnly.matches(Regex("^[0-9.]+$"))) {
        val octets = hostOnly.split(".")
        if (octets.size != 4 || octets.any { it.toIntOrNull() !in 0..255 }) {
            return "Invalid IPv4 address (octets must be 0-255)"
        }
    } else if (!hostOnly.matches(Regex("^[a-zA-Z0-9._-]+$"))) {
        return "Target contains unsupported characters"
    }
    return null
}

@Composable
fun HomeScreen(
    strings: AppStrings,
    initialTarget: String,
    scanState: ScanExecutionState,
    lastReport: ScanReport?,
    integrityReport: IntegrityReport,
    useRootMode: Boolean = false,
    historyItems: List<ScanHistoryItem> = emptyList(),
    workStatus: ScheduledWorkStatusUi = ScheduledWorkStatusUi(),
    onEnableRootMode: () -> Unit = {},
    onOpenTool: (Int) -> Unit = {},
    onOpenRouter: () -> Unit = {},
    onRunWatchdogNow: () -> Unit = {},
    onOpenWatchdogSettings: () -> Unit = {},
    onStartScan: (String, ScanProfile) -> Unit,
    onStopScan: () -> Unit,
    onViewResults: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var targetInput by rememberSaveable { mutableStateOf(initialTarget.ifBlank { "192.168.1.1" }) }
    var targetError by rememberSaveable { mutableStateOf<String?>(null) }

    LaunchedEffect(initialTarget) {
        if (targetError == null && initialTarget.isNotBlank() && targetInput != initialTarget) {
            targetInput = initialTarget
        }
    }
    var selectedProfile by rememberSaveable { mutableStateOf(ScanProfile.STANDARD) }
    var dropdownExpanded by remember { mutableStateOf(false) }
    var dismissRootWarning by rememberSaveable { mutableStateOf(false) }
    var permissionStatus by remember { mutableStateOf(PermissionHelper.checkStatus(context)) }
    var autoPrompted by rememberSaveable { mutableStateOf(false) }

    val requiredPermissions = remember { PermissionHelper.requiredRuntimePermissions() }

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

    LaunchedEffect(Unit) {
        permissionStatus = PermissionHelper.checkStatus(context)
        if (!autoPrompted && !permissionStatus.allPermissionsGranted) {
            autoPrompted = true
            permLauncher.launch(requiredPermissions)
        }
    }

    val isScanning = scanState is ScanExecutionState.Scanning
    val scanningState = scanState as? ScanExecutionState.Scanning

    val primaryDropdownProfiles = listOf(
        ScanProfile.QUICK,
        ScanProfile.STANDARD,
        ScanProfile.FULL,
        ScanProfile.AGGRESSIVE,
        ScanProfile.CUSTOM
    )

    val presetProfiles = listOf(
        ScanProfile.WEB_SERVER,
        ScanProfile.IOT_DEVICE,
        ScanProfile.PRINTER,
        ScanProfile.ROUTER,
        ScanProfile.FULL_AUDIT
    )

    val infinitePulse = rememberInfiniteTransition(label = "scan_btn_pulse")
    val btnScale by infinitePulse.animateFloat(
        initialValue = 1f,
        targetValue = if (isScanning) 1.02f else 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(800),
            repeatMode = RepeatMode.Reverse
        ),
        label = "btn_scale"
    )

    Box(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier.widthIn(max = 680.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // Root detection banner (offers 1-tap Root Mode activation)
            AnimatedVisibility(visible = integrityReport.isRooted && !useRootMode && !dismissRootWarning) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = RiskHighOrange.copy(alpha = 0.15f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, RiskHighOrange, RoundedCornerShape(12.dp))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Warning, contentDescription = null, tint = RiskHighOrange)
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "Root (su) detected! Enable Root Mode to unlock kernel ARP MAC tables & raw ICMP TTL scanning.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            TextButton(onClick = { dismissRootWarning = true }) {
                                Text("Dismiss")
                            }
                            Spacer(Modifier.width(6.dp))
                            Button(
                                onClick = onEnableRootMode,
                                modifier = Modifier.testTag("enable_root_mode_banner_button")
                            ) {
                                Text("Enable Root Mode")
                            }
                        }
                    }
                }
            }

            // Runtime Hardware Permission, Background & GPS Readiness Card
            AnimatedVisibility(visible = !permissionStatus.readyForUnrestrictedBackground) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, ElectricCyan.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Lan, contentDescription = null, tint = ElectricCyan)
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (!permissionStatus.readyForFullScan) {
                                        "Unlock Full Scanner Potential"
                                    } else {
                                        "Boost Background Scan Reliability"
                                    },
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = "Needed for Wi-Fi SSID/BSSID inspection, BLE recon, LAN mDNS & uninterrupted background scans:",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        permissionStatus.missingLabels.forEach { item ->
                            Text(
                                text = "• Required: $item",
                                style = MaterialTheme.typography.labelSmall,
                                color = RiskHighOrange
                            )
                        }
                        permissionStatus.backgroundMissingLabels.forEach { item ->
                            Text(
                                text = "• Recommended: $item",
                                style = MaterialTheme.typography.labelSmall,
                                color = ElectricCyan
                            )
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (!permissionStatus.allPermissionsGranted) {
                                Button(
                                    onClick = { permLauncher.launch(requiredPermissions) },
                                    modifier = Modifier.testTag("grant_permissions_button")
                                ) {
                                    Text("Grant Permissions")
                                }
                            }
                            val bgPerm = PermissionHelper.backgroundLocationPermissionOrNull()
                            if (permissionStatus.locationGranted && !permissionStatus.backgroundLocationGranted && bgPerm != null) {
                                OutlinedButton(
                                    onClick = { bgLocLauncher.launch(bgPerm) },
                                    modifier = Modifier.testTag("grant_background_location_button")
                                ) {
                                    Text("Allow Background Location")
                                }
                            }
                            if (!permissionStatus.batteryOptimizationIgnored) {
                                OutlinedButton(
                                    onClick = { PermissionHelper.requestIgnoreBatteryOptimizations(context) },
                                    modifier = Modifier.testTag("unrestricted_battery_button")
                                ) {
                                    Text("Unrestricted Battery")
                                }
                            }
                            if (!permissionStatus.locationServicesEnabled) {
                                OutlinedButton(
                                    onClick = { PermissionHelper.openLocationSettings(context) },
                                    modifier = Modifier.testTag("enable_location_gps_button")
                                ) {
                                    Text("Turn On GPS")
                                }
                            }
                            if (!permissionStatus.allPermissionsGranted) {
                                OutlinedButton(
                                    onClick = { PermissionHelper.openAppSettings(context) },
                                    modifier = Modifier.testTag("open_app_settings_button")
                                ) {
                                    Text("App Settings")
                                }
                            }
                        }
                    }
                }
            }

            // Executive Security Dashboard Hero & KPIs
            ExecutiveSecurityHeroCard(
                lastReport = lastReport,
                scanState = scanState,
                workStatus = workStatus,
                useRootMode = useRootMode,
                onViewResults = onViewResults
            )

            DashboardKpiGrid(
                lastReport = lastReport,
                historyItems = historyItems,
                workStatus = workStatus,
                onOpenRouter = onOpenRouter,
                onViewResults = onViewResults,
                onRunWatchdogNow = onRunWatchdogNow,
                onOpenWatchdogSettings = onOpenWatchdogSettings
            )

            RiskTrendSparklineCard(historyItems = historyItems)

            // Radar Hero Card
            val animatedScanProgress by animateFloatAsState(
                targetValue = (scanningState?.progress ?: 0f).coerceIn(0f, 1f),
                animationSpec = tween(durationMillis = 320, easing = FastOutSlowInEasing),
                label = "home_scan_progress"
            )
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(22.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        width = if (isScanning) 1.5.dp else 1.dp,
                        color = if (isScanning) ElectricCyan.copy(alpha = 0.7f) else MaterialTheme.colorScheme.outline,
                        shape = RoundedCornerShape(22.dp)
                    )
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .background(
                                    color = if (isScanning) ElectricCyan.copy(alpha = 0.16f) else MaterialTheme.colorScheme.surfaceVariant,
                                    shape = RoundedCornerShape(20.dp)
                                )
                                .padding(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .background(
                                        color = if (isScanning) ElectricCyan else com.example.ui.theme.RiskLowGreen,
                                        shape = CircleShape
                                    )
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (isScanning) "LIVE RECONNAISSANCE" else "SHIELD ARMED",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = if (isScanning) ElectricCyan else com.example.ui.theme.RiskLowGreen,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        val hostCount = scanningState?.discoveredHosts?.size ?: lastReport?.connectedDevices?.size ?: 0
                        if (hostCount > 0) {
                            Text(
                                text = "$hostCount LAN Devices",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = ElectricCyan,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    Spacer(Modifier.height(6.dp))

                    RadarCanvas(
                        isScanning = isScanning,
                        discoveredPorts = scanningState?.discoveredPorts ?: lastReport?.openPorts.orEmpty(),
                        progress = animatedScanProgress,
                        discoveredHostCount = scanningState?.discoveredHosts?.size ?: lastReport?.connectedDevices?.size ?: 0,
                        discoveredHosts = scanningState?.discoveredHosts ?: lastReport?.discoveredHosts.orEmpty()
                    )

                    AnimatedContent(targetState = isScanning, label = "radar_status_content") { scanningNow ->
                        if (scanningNow && scanningState != null) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Spacer(Modifier.height(10.dp))
                                LinearProgressIndicator(
                                    progress = { animatedScanProgress },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(6.dp),
                                    color = ElectricCyan
                                )
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = scanningState.phaseLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = ElectricCyan
                                )
                                if (scanningState.discoveredHosts.isNotEmpty()) {
                                    Text(
                                        text = "${scanningState.discoveredHosts.size} device(s) detected so far",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = com.example.ui.theme.RiskLowGreen
                                    )
                                }
                                if (scanningState.discoveredPorts.isNotEmpty()) {
                                    Text(
                                        text = "Open: ${scanningState.discoveredPorts.take(6).joinToString { "${it.port}/${it.service}" }}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        } else if (scanState is ScanExecutionState.Error) {
                            Text(
                                text = scanState.message,
                                style = MaterialTheme.typography.bodySmall,
                                color = RiskCriticalRed
                            )
                        } else {
                            Text(
                                text = "Ready for Target & LAN Device Discovery",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            val coroutineScope = rememberCoroutineScope()

            // Target Input & Quick Chips
            OutlinedTextField(
                value = targetInput,
                onValueChange = {
                    targetInput = it
                    targetError = validateScanTarget(it)
                },
                label = { Text(strings.targetHint) },
                isError = targetError != null,
                supportingText = targetError?.let { err ->
                    {
                        Text(
                            text = err,
                            color = RiskCriticalRed,
                            modifier = Modifier.testTag("target_input_error")
                        )
                    }
                },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                leadingIcon = { Icon(Icons.Default.Router, contentDescription = null, tint = ElectricCyan) },
                trailingIcon = {
                    IconButton(
                        onClick = {
                            coroutineScope.launch {
                                NetworkToolsRunner.detectActiveLanSubnet(context)?.let { subnet ->
                                    targetInput = subnet
                                    targetError = null
                                }
                            }
                        },
                        modifier = Modifier.testTag("detect_lan_subnet_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.MyLocation,
                            contentDescription = "Detect active LAN subnet",
                            tint = ElectricCyan
                        )
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("target_input"),
                shape = RoundedCornerShape(14.dp)
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = false,
                    onClick = {
                        coroutineScope.launch {
                            NetworkToolsRunner.detectActiveLanSubnet(context)?.let {
                                targetInput = it
                                targetError = null
                            }
                        }
                    },
                    label = { Text("Detect My LAN", style = MaterialTheme.typography.labelSmall) }
                )
                listOf("192.168.1.1", "192.168.1.0/24", "scanme.nmap.org", "cloudflare.com").forEach { sample ->
                    FilterChip(
                        selected = targetInput == sample,
                        onClick = {
                            targetInput = sample
                            targetError = null
                        },
                        label = { Text(sample, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            // Scan Profile Dropdown
            Box(modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { dropdownExpanded = true },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .testTag("scan_profile_dropdown"),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Default.Security, contentDescription = null, tint = ElectricCyan)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "${strings.scanProfile}: ${selectedProfile.label} (${selectedProfile.portCountDesc})",
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Icon(Icons.Default.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(
                    expanded = dropdownExpanded,
                    onDismissRequest = { dropdownExpanded = false }
                ) {
                    primaryDropdownProfiles.forEach { profile ->
                        DropdownMenuItem(
                            text = { Text("${profile.label} — ${profile.portCountDesc}") },
                            onClick = {
                                selectedProfile = profile
                                dropdownExpanded = false
                            }
                        )
                    }
                }
            }

            // Preset Profile Buttons
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                presetProfiles.forEach { preset ->
                    val selected = selectedProfile == preset
                    FilterChip(
                        selected = selected,
                        onClick = { selectedProfile = preset },
                        label = { Text(preset.label) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = ElectricCyan.copy(alpha = 0.22f),
                            selectedLabelColor = ElectricCyan
                        )
                    )
                }
            }

            // Start / Stop Scan CTA + 1-Tap Full Wi-Fi LAN Scan
            Button(
                onClick = {
                    if (isScanning) {
                        onStopScan()
                    } else {
                        val err = validateScanTarget(targetInput)
                        targetError = err
                        if (err == null) {
                            onStartScan(targetInput.trim(), selectedProfile)
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(58.dp)
                    .scale(btnScale)
                    .testTag("start_scan_button"),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isScanning) RiskCriticalRed else ElectricCyan,
                    contentColor = if (isScanning) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
                )
            ) {
                Icon(
                    imageVector = if (isScanning) Icons.Default.Stop else Icons.Default.PlayArrow,
                    contentDescription = null,
                    modifier = Modifier.size(24.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (isScanning) strings.stopScan else strings.startScan,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            if (!isScanning) {
                OutlinedButton(
                    onClick = {
                        coroutineScope.launch {
                            val subnet = NetworkToolsRunner.detectActiveLanSubnet(context) ?: "192.168.1.0/24"
                            targetInput = subnet
                            targetError = null
                            onStartScan(subnet, ScanProfile.QUICK)
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("scan_entire_lan_button"),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Default.Lan, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Scan Entire Wi-Fi LAN (Find All Phones & Devices)", fontWeight = FontWeight.SemiBold)
                }
            }

            // Quick Action Hub (Speed Test, Wi-Fi Scanner, Router, Subnet Calc)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { onOpenTool(0) },
                    modifier = Modifier.testTag("home_speed_test_shortcut")
                ) {
                    Icon(Icons.Default.Speed, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Speed Test")
                }
                OutlinedButton(
                    onClick = { onOpenTool(1) },
                    modifier = Modifier.testTag("home_wifi_scanner_shortcut")
                ) {
                    Icon(Icons.Default.Wifi, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Wi-Fi Scanner")
                }
                OutlinedButton(
                    onClick = onOpenRouter,
                    modifier = Modifier.testTag("home_router_shortcut")
                ) {
                    Icon(Icons.Default.Router, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Router & Devices")
                }
                OutlinedButton(
                    onClick = { onOpenTool(3) },
                    modifier = Modifier.testTag("home_subnet_shortcut")
                ) {
                    Icon(Icons.Default.Calculate, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Subnet Calc")
                }
            }

            // Quick Stats from Last Scan
            if (lastReport != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
                        .clickable { onViewResults() }
                        .testTag("last_scan_stats_card")
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = if (lastReport.threatScore <= 30) Icons.Default.CheckCircle else Icons.Default.Shield,
                            contentDescription = null,
                            tint = riskColorForScore(lastReport.threatScore),
                            modifier = Modifier.size(34.dp)
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = strings.lastScanStats,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = "${lastReport.target} • ${lastReport.connectedDevices.size} devices",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "${lastReport.openPorts.size} ${strings.openPorts} • ${lastReport.allCves.size} CVEs • ${lastReport.osGuess}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text(
                                text = "${lastReport.threatScore}/100",
                                style = MaterialTheme.typography.titleLarge,
                                color = riskColorForScore(lastReport.threatScore),
                                fontWeight = FontWeight.Bold
                            )
                            RiskLevelBadge(riskLevel = lastReport.riskLevel)
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}
