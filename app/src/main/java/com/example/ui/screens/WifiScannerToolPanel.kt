package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.BluetoothDeviceInfo
import com.example.scanner.ChannelCongestionStat
import com.example.scanner.NearbyWifiNetwork
import com.example.scanner.NetworkTelemetryHelper
import com.example.scanner.WifiDeviceKind
import com.example.scanner.WifiSecurityCategory
import com.example.scanner.WifiSpectrumScanner
import com.example.scanner.WifiSpectrumSnapshot
import com.example.security.PermissionHelper
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WifiScannerToolPanel(
    defaultAutoRefreshSec: Int = 0
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var snapshot by remember { mutableStateOf<WifiSpectrumSnapshot?>(null) }
    var isScanning by remember { mutableStateOf(false) }
    var autoRefresh by remember(defaultAutoRefreshSec) { mutableStateOf(defaultAutoRefreshSec > 0) }
    var subTab by remember { mutableIntStateOf(0) }
    var filterMode by remember { mutableStateOf("ALL") }
    var searchQuery by remember { mutableStateOf("") }
    var inspectedNetwork by remember { mutableStateOf<NearbyWifiNetwork?>(null) }
    var permStatus by remember { mutableStateOf(PermissionHelper.checkStatus(context)) }

    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        permStatus = PermissionHelper.checkStatus(context)
        scope.launch {
            isScanning = true
            snapshot = WifiSpectrumScanner.scanNearbySpectrum(context, includeBle = true)
            isScanning = false
        }
    }

    fun triggerScan() {
        if (isScanning) return
        scope.launch {
            isScanning = true
            permStatus = PermissionHelper.checkStatus(context)
            snapshot = WifiSpectrumScanner.scanNearbySpectrum(context, includeBle = true)
            isScanning = false
        }
    }

    LaunchedEffect(Unit) {
        triggerScan()
    }

    LaunchedEffect(autoRefresh) {
        if (autoRefresh) {
            val intervalMs = (defaultAutoRefreshSec.takeIf { it > 0 } ?: 10) * 1000L
            while (autoRefresh) {
                delay(intervalMs)
                if (!isScanning) {
                    isScanning = true
                    snapshot = WifiSpectrumScanner.scanNearbySpectrum(context, includeBle = true)
                    isScanning = false
                }
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // Header & Control Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Wifi, contentDescription = null, tint = ElectricCyan)
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text("Wi-Fi & Nearby Device Scanner", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text(
                                text = "Scans routers, phones, hotspots, open & secure Wi-Fi + BLE",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Button(
                        onClick = { triggerScan() },
                        enabled = !isScanning,
                        modifier = Modifier.testTag("wifi_spectrum_scan_button")
                    ) {
                        if (isScanning) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(4.dp))
                        Text(if (isScanning) "Scanning" else "Scan")
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Auto Live Sweep (${if (defaultAutoRefreshSec > 0) "${defaultAutoRefreshSec}s" else "10s"})",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Switch(checked = autoRefresh, onCheckedChange = { autoRefresh = it })
                }

                val snap = snapshot
                if (snap != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        SpectrumCounterChip("Open", snap.openCount, if (snap.openCount > 0) RiskCriticalRed else RiskLowGreen, Modifier.weight(1f))
                        SpectrumCounterChip("Secure", snap.secureCount, RiskLowGreen, Modifier.weight(1f))
                        SpectrumCounterChip("Routers", snap.routerCount, ElectricCyan, Modifier.weight(1f))
                        SpectrumCounterChip("Phones", snap.phoneHotspotCount, RiskMediumYellow, Modifier.weight(1f))
                    }
                }
            }
        }

        // Permission Prompt Card if Location / Nearby Wi-Fi / GPS missing
        val missingNote = snapshot?.permissionMissingNote
        if (!permStatus.locationGranted || !permStatus.locationServicesEnabled || missingNote != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = RiskHighOrange.copy(alpha = 0.14f)),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, RiskHighOrange, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = RiskHighOrange)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = missingNote ?: "Grant Location & enable GPS so Android exposes nearby Wi-Fi BSSIDs and hotspots.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!permStatus.allPermissionsGranted) {
                            Button(onClick = { permLauncher.launch(PermissionHelper.requiredRuntimePermissions()) }) {
                                Text("Grant Permissions")
                            }
                        }
                        if (!permStatus.locationServicesEnabled) {
                            OutlinedButton(onClick = { PermissionHelper.openLocationSettings(context) }) {
                                Text("Enable GPS")
                            }
                        }
                    }
                }
            }
        }

        val snap = snapshot
        if (snap != null) {
            if (snap.evilTwinSsids.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.14f)),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, RiskCriticalRed, RoundedCornerShape(14.dp))
                ) {
                    Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = RiskCriticalRed)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Evil Twin Warning: ${snap.evilTwinSsids.joinToString()} broadcasts both Open and Encrypted access points.",
                            style = MaterialTheme.typography.bodySmall,
                            color = RiskCriticalRed,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            TabRow(selectedTabIndex = subTab) {
                Tab(
                    selected = subTab == 0,
                    onClick = { subTab = 0 },
                    text = { Text("Wi-Fi (${snap.networks.size})", maxLines = 1) }
                )
                Tab(
                    selected = subTab == 1,
                    onClick = { subTab = 1 },
                    text = { Text("RF Map", maxLines = 1) }
                )
                Tab(
                    selected = subTab == 2,
                    onClick = { subTab = 2 },
                    text = { Text("Channels", maxLines = 1) }
                )
                Tab(
                    selected = subTab == 3,
                    onClick = { subTab = 3 },
                    text = { Text("BLE (${snap.bleDevices.size})", maxLines = 1) }
                )
            }

            when (subTab) {
                0 -> {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        label = { Text("Search SSID, BSSID, router vendor, or channel") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp)
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val chips = listOf(
                            "ALL" to "All (${snap.networks.size})",
                            "OPEN" to "Open (${snap.openCount})",
                            "SECURE" to "Secure (${snap.secureCount})",
                            "ROUTERS" to "Routers (${snap.routerCount})",
                            "PHONES" to "Phones (${snap.phoneHotspotCount})",
                            "IOT" to "Printers/IoT (${snap.iotCount})",
                            "5G" to "5/6 GHz"
                        )
                        chips.forEach { (key, label) ->
                            FilterChip(
                                selected = filterMode == key,
                                onClick = { filterMode = key },
                                label = { Text(label) }
                            )
                        }
                    }

                    val filtered = remember(snap.networks, filterMode, searchQuery) {
                        val base = when (filterMode) {
                            "OPEN" -> snap.networks.filter { it.isOpen || it.securityCategory == WifiSecurityCategory.WEP }
                            "SECURE" -> snap.networks.filter { it.isSecure }
                            "ROUTERS" -> snap.networks.filter { it.deviceKind == WifiDeviceKind.ROUTER }
                            "PHONES" -> snap.networks.filter { it.deviceKind == WifiDeviceKind.PHONE_HOTSPOT }
                            "IOT" -> snap.networks.filter { it.deviceKind == WifiDeviceKind.PRINTER_IOT }
                            "5G" -> snap.networks.filter { it.frequencyMhz >= 4900 }
                            else -> snap.networks
                        }
                        val q = searchQuery.trim()
                        if (q.isBlank()) base else base.filter {
                            it.ssid.contains(q, true) ||
                                it.bssid.contains(q, true) ||
                                it.vendor.contains(q, true) ||
                                "ch ${it.channel}".contains(q, true)
                        }
                    }

                    if (filtered.isEmpty()) {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                            modifier = Modifier
                                .fillMaxWidth()
                                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                        ) {
                            Column(modifier = Modifier.padding(18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(Icons.Default.Radar, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(28.dp))
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = "No matching Wi-Fi access points found for current filter.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    } else {
                        filtered.forEach { net ->
                            NearbyWifiNetworkCard(
                                net = net,
                                onClick = { inspectedNetwork = net }
                            )
                        }
                    }
                }

                1 -> {
                    WifiProximityRadarMapPanel(
                        snap = snap,
                        isScanning = isScanning,
                        onSelectNetwork = { inspectedNetwork = it }
                    )
                }

                2 -> {
                    ChannelAnalyzerPanel(snap = snap)
                }

                3 -> {
                    NearbyBlePhonesDevicesPanel(bleDevices = snap.bleDevices)
                }
            }
        }
    }

    inspectedNetwork?.let { net ->
        ModalBottomSheet(onDismissRequest = { inspectedNetwork = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(net.ssid, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Text("${net.deviceKind.label} • ${net.vendor}", style = MaterialTheme.typography.bodyMedium, color = ElectricCyan)
                WifiInspectRow("BSSID (MAC)", net.bssid)
                WifiInspectRow("Security", net.securityCategory.label)
                WifiInspectRow("Capabilities", net.capabilitiesRaw.ifBlank { "[ESS]" })
                WifiInspectRow("Signal Strength", "${net.rssiDbm} dBm (${net.signalPercent}%)")
                WifiInspectRow(
                    "Estimated Distance",
                    String.format(Locale.US, "%.1f m / %.1f ft", net.estimatedMeters, net.estimatedFeet)
                )
                WifiInspectRow("Band & Channel", "${net.bandLabel} • Ch ${net.channel} (${net.frequencyMhz} MHz, ${net.channelWidthMhz} MHz wide)")
                WifiInspectRow("Standard", net.wifiStandard)
                WifiInspectRow("WPS Exposed", if (net.hasWps) "YES (PIN Risk)" else "No")
                if (net.riskNotes.isNotEmpty()) {
                    Text("Security Findings:", style = MaterialTheme.typography.labelLarge, color = RiskHighOrange)
                    net.riskNotes.forEach { r ->
                        Text("• $r", style = MaterialTheme.typography.bodySmall, color = RiskCriticalRed)
                    }
                }
                Spacer(Modifier.height(14.dp))
            }
        }
    }
}

@Composable
private fun NearbyWifiNetworkCard(
    net: NearbyWifiNetwork,
    onClick: () -> Unit
) {
    val secColor = when (net.securityCategory) {
        WifiSecurityCategory.OPEN, WifiSecurityCategory.WEP -> RiskCriticalRed
        WifiSecurityCategory.WPA -> RiskHighOrange
        WifiSecurityCategory.WPA3 -> ElectricCyan
        WifiSecurityCategory.WPA2, WifiSecurityCategory.ENTERPRISE -> RiskLowGreen
    }
    val kindIcon = when (net.deviceKind) {
        WifiDeviceKind.PHONE_HOTSPOT -> Icons.Default.Smartphone
        WifiDeviceKind.PRINTER_IOT -> Icons.Default.Print
        else -> Icons.Default.Router
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(
                width = if (net.isConnected || net.isOpen) 1.5.dp else 1.dp,
                color = if (net.isConnected) ElectricCyan else if (net.isOpen) RiskCriticalRed else MaterialTheme.colorScheme.outline,
                shape = RoundedCornerShape(14.dp)
            )
            .clickable { onClick() }
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                    Icon(kindIcon, contentDescription = net.deviceKind.label, tint = ElectricCyan, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = net.ssid,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                            if (net.isConnected) {
                                Text(
                                    text = "CONNECTED",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = ElectricCyan,
                                    modifier = Modifier
                                        .background(ElectricCyan.copy(alpha = 0.16f), RoundedCornerShape(4.dp))
                                        .padding(horizontal = 5.dp, vertical = 1.dp)
                                )
                            }
                        }
                        Text(
                            text = "${net.bssid} • ${net.vendor} • ${net.deviceKind.label}",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .background(secColor.copy(alpha = 0.14f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Icon(
                        imageVector = if (net.isOpen) Icons.Default.LockOpen else Icons.Default.Lock,
                        contentDescription = net.securityCategory.label,
                        tint = secColor,
                        modifier = Modifier.size(13.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = net.securityCategory.label,
                        style = MaterialTheme.typography.labelSmall,
                        color = secColor,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            LinearProgressIndicator(
                progress = { (net.signalPercent / 100f).coerceIn(0.05f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(5.dp)
                    .clip(RoundedCornerShape(3.dp)),
                color = secColor
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "${net.rssiDbm} dBm (${net.signalPercent}%) • ~${String.format(Locale.US, "%.1fm / %.0fft", net.estimatedMeters, net.estimatedFeet)}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = ElectricCyan
                )
                Text(
                    text = "${net.bandLabel} Ch ${net.channel} • ${net.wifiStandard}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (net.riskNotes.isNotEmpty()) {
                Text(
                    text = net.riskNotes.first(),
                    style = MaterialTheme.typography.labelSmall,
                    color = RiskCriticalRed
                )
            }
        }
    }
}

@Composable
private fun ChannelAnalyzerPanel(snap: WifiSpectrumSnapshot) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Recommended Optimal Channels", style = MaterialTheme.typography.titleSmall, color = ElectricCyan)
                if (snap.networks.isEmpty() || (snap.bestChannel24 <= 0 && snap.bestChannel5 <= 0)) {
                    Text(
                        text = "No nearby Wi-Fi APs sampled yet. Tap Scan with Location & Wi-Fi enabled to measure channel congestion.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text(
                        text = buildList {
                            if (snap.bestChannel24 > 0) add("2.4 GHz Best: Ch ${snap.bestChannel24}")
                            if (snap.bestChannel5 > 0) add("5 GHz Best: Ch ${snap.bestChannel5}")
                        }.joinToString("   •   "),
                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = RiskLowGreen,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Setting your router to the least congested channel minimizes co-channel interference from neighboring APs and phone hotspots.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        ChannelBarChartCard("2.4 GHz Spectrum Congestion", snap.channels24, snap.bestChannel24)
        ChannelBarChartCard("5 GHz Spectrum Congestion", snap.channels5, snap.bestChannel5)
    }
}

@Composable
private fun WifiProximityRadarMapPanel(
    snap: WifiSpectrumSnapshot,
    isScanning: Boolean,
    onSelectNetwork: (NearbyWifiNetwork) -> Unit
) {
    val infinite = rememberInfiniteTransition(label = "wifi_rf_map")
    val sweepAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(2600, easing = LinearEasing), RepeatMode.Restart),
        label = "rf_sweep"
    )
    val pulse by infinite.animateFloat(
        initialValue = 0.72f,
        targetValue = 1.28f,
        animationSpec = infiniteRepeatable(tween(950, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "rf_pulse"
    )

    val textMeasurer = rememberTextMeasurer()
    val labelColor = MaterialTheme.colorScheme.onSurface
    val subColor = MaterialTheme.colorScheme.onSurfaceVariant
    val ringColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
    val surfaceBg = MaterialTheme.colorScheme.surfaceVariant
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }
    val nets = remember(snap.networks) { snap.networks.take(26) }
    val bleList = remember(snap.bleDevices) { snap.bleDevices.filter { it.rssi < 0 }.take(14) }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
            .testTag("wifi_rf_proximity_map")
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "RF & Proximity Radar Map",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Tap any router or hotspot blip for full channel & risk specs",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    text = "${nets.size} APs • ${bleList.size} BLE",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = ElectricCyan
                )
            }

            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(310.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(surfaceBg.copy(alpha = 0.48f))
                    .onSizeChanged { canvasSize = it }
                    .pointerInput(nets) {
                        detectTapGestures { tapOffset ->
                            val cx = canvasSize.width / 2f
                            val cy = canvasSize.height / 2f
                            val maxR = (minOf(canvasSize.width, canvasSize.height) / 2f - 28.dp.toPx()).coerceAtLeast(50f)
                            nets.forEachIndexed { idx, net ->
                                val angle = (2.0 * PI * ((net.bssid.hashCode().and(0xFF) + idx * 31) % 360) / 360.0)
                                val frac = (net.estimatedMeters.coerceIn(1.5, 40.0) / 40.0 * 0.72 + 0.2).toFloat()
                                val nx = cx + (cos(angle) * maxR * frac).toFloat()
                                val ny = cy + (sin(angle) * maxR * frac).toFloat()
                                if (hypot(tapOffset.x - nx, tapOffset.y - ny) <= 26.dp.toPx()) {
                                    onSelectNetwork(net)
                                    return@detectTapGestures
                                }
                            }
                        }
                    }
            ) {
                val center = Offset(size.width / 2f, size.height / 2f)
                val maxR = (minOf(size.width, size.height) / 2f - 28.dp.toPx()).coerceAtLeast(50f)

                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(ElectricCyan.copy(alpha = 0.14f), Color.Transparent),
                        center = center,
                        radius = maxR
                    ),
                    radius = maxR,
                    center = center
                )

                listOf(0.32f to "5m", 0.65f to "15m", 1.0f to "35m+").forEach { (f, tag) ->
                    val r = maxR * f
                    drawCircle(
                        color = ringColor,
                        radius = r,
                        center = center,
                        style = Stroke(width = 1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f)))
                    )
                    val t = textMeasurer.measure(tag, TextStyle(color = subColor.copy(alpha = 0.72f), fontSize = 8.5.sp, fontFamily = JetBrainsMonoFontFamily))
                    drawText(t, topLeft = Offset(center.x - t.size.width / 2f, center.y - r - t.size.height))
                }

                // Sweep beam
                val sweepBrush = Brush.sweepGradient(
                    0.0f to Color.Transparent,
                    0.76f to Color.Transparent,
                    1.0f to ElectricCyan.copy(alpha = if (isScanning) 0.42f else 0.22f),
                    center = center
                )
                drawArc(
                    brush = sweepBrush,
                    startAngle = sweepAngle - 85f,
                    sweepAngle = 86f,
                    useCenter = true,
                    topLeft = Offset(center.x - maxR, center.y - maxR),
                    size = Size(maxR * 2f, maxR * 2f)
                )

                // Plot BLE devices as small blue/violet dots
                bleList.forEachIndexed { idx, ble ->
                    val angle = (2.0 * PI * ((ble.address.hashCode().and(0xFF) + idx * 43) % 360) / 360.0)
                    val distM = NetworkTelemetryHelper.estimateDistanceMetersFromRssi(ble.rssi, 2402)
                    val frac = (distM.coerceIn(1.0, 35.0) / 35.0 * 0.7 + 0.18).toFloat()
                    val bx = center.x + (cos(angle) * maxR * frac).toFloat()
                    val by = center.y + (sin(angle) * maxR * frac).toFloat()
                    drawCircle(color = Color(0xFF8E9BFF).copy(alpha = 0.75f), radius = 4.dp.toPx(), center = Offset(bx, by))
                }

                // Plot Wi-Fi access points
                nets.forEachIndexed { idx, net ->
                    val angle = (2.0 * PI * ((net.bssid.hashCode().and(0xFF) + idx * 31) % 360) / 360.0)
                    val frac = (net.estimatedMeters.coerceIn(1.5, 40.0) / 40.0 * 0.72 + 0.2).toFloat()
                    val nx = center.x + (cos(angle) * maxR * frac).toFloat()
                    val ny = center.y + (sin(angle) * maxR * frac).toFloat()
                    val color = when {
                        net.isOpen || net.securityCategory == WifiSecurityCategory.WEP -> RiskCriticalRed
                        net.deviceKind == WifiDeviceKind.PHONE_HOTSPOT -> RiskMediumYellow
                        net.securityCategory == WifiSecurityCategory.WPA3 -> ElectricCyan
                        else -> RiskLowGreen
                    }
                    if (net.isConnected || net.isOpen) {
                        drawCircle(color = color.copy(alpha = 0.26f), radius = 12.dp.toPx() * pulse, center = Offset(nx, ny))
                    }
                    drawCircle(color = color, radius = if (net.isConnected) 7.dp.toPx() else 5.5.dp.toPx(), center = Offset(nx, ny))

                    val ssidShort = net.ssid.ifBlank { "Hidden" }.take(11)
                    val l = textMeasurer.measure(ssidShort, TextStyle(color = labelColor, fontSize = 8.sp, fontWeight = FontWeight.Medium))
                    drawRoundRect(
                        color = surfaceBg.copy(alpha = 0.85f),
                        topLeft = Offset(nx - l.size.width / 2f - 3f, ny + 7.dp.toPx()),
                        size = Size(l.size.width + 6f, l.size.height + 2f),
                        cornerRadius = CornerRadius(4f, 4f)
                    )
                    drawText(l, topLeft = Offset(nx - l.size.width / 2f, ny + 7.dp.toPx() + 1f))
                }

                // YOU center beacon
                drawCircle(color = ElectricCyan.copy(alpha = 0.3f), radius = 11.dp.toPx(), center = center)
                drawCircle(color = ElectricCyan, radius = 6.dp.toPx(), center = center)
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                RfLegendItem(RiskCriticalRed, "Open / WEP")
                RfLegendItem(RiskLowGreen, "WPA2")
                RfLegendItem(ElectricCyan, "WPA3")
                RfLegendItem(RiskMediumYellow, "Phone Hotspot")
                RfLegendItem(Color(0xFF8E9BFF), "BLE Device")
            }
        }
    }
}

@Composable
private fun RfLegendItem(color: Color, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .background(color, androidx.compose.foundation.shape.CircleShape)
        )
        Spacer(Modifier.width(4.dp))
        Text(text, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ChannelBarChartCard(
    title: String,
    stats: List<ChannelCongestionStat>,
    bestChannel: Int
) {
    val maxAp = (stats.maxOfOrNull { it.apCount } ?: 1).coerceAtLeast(1)
    val grow by animateFloatAsState(
        targetValue = 1f,
        animationSpec = tween(durationMillis = 650, easing = FastOutSlowInEasing),
        label = "channel_bars_grow"
    )
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                val hasBest = bestChannel > 0 && stats.any { it.apCount > 0 }
                Text(
                    text = if (hasBest) "BEST: Ch $bestChannel" else "No APs sampled",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = if (hasBest) RiskLowGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.Bold
                )
            }
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(105.dp)
                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                    .padding(10.dp)
            ) {
                val count = stats.size.coerceAtLeast(1)
                val slotW = size.width / count
                val barW = slotW * 0.55f
                stats.forEachIndexed { idx, st ->
                    val frac = st.apCount.toFloat() / maxAp.toFloat()
                    val h = ((frac * size.height * 0.85f) * grow).coerceAtLeast(4.dp.toPx())
                    val x = idx * slotW + (slotW - barW) / 2f
                    val y = size.height - h
                    val color = when {
                        bestChannel > 0 && st.channel == bestChannel -> RiskLowGreen
                        st.apCount == 0 -> RiskLowGreen
                        st.apCount <= 2 -> ElectricCyan
                        else -> RiskHighOrange
                    }
                    drawRoundRect(
                        color = color,
                        topLeft = Offset(x, y),
                        size = Size(barW, h),
                        cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
                    )
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceAround) {
                stats.forEach { st ->
                    val isBest = bestChannel > 0 && st.channel == bestChannel
                    Text(
                        text = "Ch${st.channel}\n(${st.apCount})",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = if (isBest) RiskLowGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = if (isBest) FontWeight.Bold else FontWeight.Normal
                    )
                }
            }
        }
    }
}

@Composable
private fun NearbyBlePhonesDevicesPanel(bleDevices: List<BluetoothDeviceInfo>) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (bleDevices.isEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(Icons.Default.Bluetooth, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(28.dp))
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "No nearby Bluetooth/BLE devices detected. Ensure Bluetooth & Location permissions are granted.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            bleDevices.forEach { dev ->
                val vendor = NetworkTelemetryHelper.lookupVendor(dev.address)
                val distM = NetworkTelemetryHelper.estimateDistanceMetersFromRssi(dev.rssi, 2402)
                val distFt = NetworkTelemetryHelper.metersToFeet(distM)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp))
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Bluetooth, contentDescription = null, tint = ElectricCyan)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(dev.name.ifBlank { "BLE Device" }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                Text(
                                    text = "${dev.address} • $vendor${if (dev.paired) " • PAIRED" else ""}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            if (dev.rssi < 0) {
                                Text(
                                    text = "${dev.rssi} dBm",
                                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = ElectricCyan
                                )
                                Text(
                                    text = String.format(Locale.US, "~%.1fm / %.0fft", distM, distFt),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                Text(
                                    text = if (dev.paired) "Paired" else "Unknown RSSI",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "Not in BLE range",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SpectrumCounterChip(
    label: String,
    count: Int,
    color: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .background(color.copy(alpha = 0.12f), RoundedCornerShape(10.dp))
            .padding(vertical = 6.dp, horizontal = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "$count",
            style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
            fontWeight = FontWeight.Bold,
            color = color
        )
        Text(label, style = MaterialTheme.typography.labelSmall, color = color)
    }
}

@Composable
private fun WifiInspectRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(12.dp))
        Text(value, style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily), fontWeight = FontWeight.Medium)
    }
}
