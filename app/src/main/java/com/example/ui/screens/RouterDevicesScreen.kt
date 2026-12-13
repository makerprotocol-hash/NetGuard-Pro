package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CastConnected
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Sensors
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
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
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.ConnectedDeviceDetail
import com.example.model.DiscoveredHost
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RiskLevel
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.scanner.DeviceClassifier
import com.example.scanner.NetworkTelemetryHelper
import com.example.ui.ScanExecutionState
import com.example.ui.components.RiskLevelBadge
import com.example.ui.components.riskColorForScore
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow
import kotlinx.coroutines.delay
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RouterDevicesScreen(
    report: ScanReport?,
    scanState: ScanExecutionState = ScanExecutionState.Idle,
    cachedHosts: List<DiscoveredHost> = emptyList(),
    useRootMode: Boolean = false,
    showHeaderControls: Boolean = true,
    onRefreshLan: () -> Unit = {},
    onScanTarget: (String, ScanProfile) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier
) {
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
    }

    var searchQuery by rememberSaveable { mutableStateOf("") }
    var filterMode by rememberSaveable { mutableStateOf("ALL") }
    var showProximityMap by rememberSaveable { mutableStateOf(true) }
    var inspectedDevice by remember { mutableStateOf<ConnectedDeviceDetail?>(null) }

    val isScanning = scanState is ScanExecutionState.Scanning
    val scanningState = scanState as? ScanExecutionState.Scanning
    val errorState = scanState as? ScanExecutionState.Error

    val livePreviewHosts = scanningState?.discoveredHosts?.takeIf { it.isNotEmpty() } ?: cachedHosts
    val devices = remember(report?.connectedDevices, livePreviewHosts) {
        val reported = report?.connectedDevices.orEmpty()
        if (reported.isNotEmpty()) {
            reported
        } else {
            livePreviewHosts.map { host ->
                val vendor = if (host.mac.isNotBlank()) NetworkTelemetryHelper.lookupVendor(host.mac) else "Discovered Host"
                ConnectedDeviceDetail(
                    ip = host.ip,
                    mac = host.mac,
                    deviceName = host.hostname.ifBlank { host.ip },
                    vendor = vendor,
                    deviceType = if (host.osGuess != "Unknown") host.osGuess else "LAN Node",
                    osGuess = host.osGuess,
                    reachableVia = host.reachableVia,
                    firstSeenMillis = 0L,
                    lastSeenMillis = nowMs,
                    rttMs = host.rttMs,
                    estimatedDistanceMeters = 0.0,
                    distanceSource = if (host.rttMs > 0L) "LAN Peer (${host.rttMs}ms RTT • No RF RSSI)" else "LAN Peer (No RF RSSI)",
                    connectionEatLevel = if (host.openPorts.isEmpty()) "Passive Host" else "${host.openPorts.size} Open Port(s)",
                    connectionEatScore = if (host.openPorts.isEmpty()) 0 else (host.openPorts.size * 15).coerceIn(10, 90),
                    estimatedActivityNote = if (host.rttMs > 0L) {
                        "Live discovery (${host.reachableVia}, ${host.rttMs} ms)"
                    } else {
                        "Live discovery (${host.reachableVia})"
                    },
                    openPorts = host.openPorts.map { port ->
                        PortResult(
                            port = port,
                            hostIp = host.ip,
                            state = PortState.OPEN,
                            service = "TCP/$port"
                        )
                    },
                    riskScore = host.riskScore,
                    isRandomizedMac = host.mac.isNotBlank() && DeviceClassifier.isRandomizedMac(host.mac)
                )
            }
        }
    }

    val filteredDevices = remember(devices, searchQuery, filterMode) {
        val base = when (filterMode) {
            "APPLE" -> devices.filter {
                it.deviceName.contains("iphone", true) ||
                    it.deviceName.contains("ipad", true) ||
                    it.deviceName.contains("mac", true) ||
                    it.vendor.contains("apple", true) ||
                    it.osGuess.contains("iOS", true) ||
                    it.osGuess.contains("macOS", true)
            }
            "ANDROID" -> devices.filter {
                it.osGuess.contains("android", true) ||
                    it.deviceType.contains("android", true) ||
                    it.vendor.contains("samsung", true) ||
                    it.vendor.contains("google", true) ||
                    it.vendor.contains("xiaomi", true) ||
                    it.vendor.contains("oneplus", true)
            }
            "THREATS" -> devices.filter { it.potentialThreats.isNotEmpty() || it.riskScore >= 40 }
            "HEAVY" -> devices.filter { it.connectionEatScore >= 45 }
            "PORTS" -> devices.filter { it.openPorts.isNotEmpty() }
            else -> devices
        }
        val q = searchQuery.trim()
        if (q.isBlank()) base else base.filter { d ->
            d.deviceName.contains(q, ignoreCase = true) ||
                d.modelGuess.contains(q, ignoreCase = true) ||
                d.osGuess.contains(q, ignoreCase = true) ||
                d.ip.contains(q, ignoreCase = true) ||
                d.mac.contains(q, ignoreCase = true) ||
                d.vendor.contains(q, ignoreCase = true) ||
                d.deviceType.contains(q, ignoreCase = true)
        }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .widthIn(max = 860.dp)
                .fillMaxSize()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (showHeaderControls) {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Router & Connected Devices",
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (useRootMode) {
                                    "Root Kernel Mode • Full ARP MAC & Distance Telemetry"
                                } else {
                                    "Live Gateway Telemetry, Bandwidth Load & Range"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (useRootMode) RiskLowGreen else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Button(
                            onClick = onRefreshLan,
                            enabled = !isScanning,
                            modifier = Modifier.testTag("refresh_router_devices_button")
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (isScanning) "Scanning..." else "Scan LAN")
                        }
                    }
                }
            }

            if (scanningState != null) {
                item {
                    val animProg by animateFloatAsState(
                        targetValue = scanningState.progress.coerceIn(0f, 1f),
                        animationSpec = tween(durationMillis = 300, easing = FastOutSlowInEasing),
                        label = "router_scan_prog"
                    )
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, ElectricCyan.copy(alpha = 0.65f), RoundedCornerShape(14.dp))
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = scanningState.phaseLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = ElectricCyan,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = "${scanningState.discoveredHosts.size} found",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = RiskLowGreen,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            LinearProgressIndicator(
                                progress = { animProg },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(4.dp)),
                                color = ElectricCyan
                            )
                        }
                    }
                }
            }

            if (errorState != null) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.12f)),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, RiskCriticalRed.copy(alpha = 0.55f), RoundedCornerShape(14.dp))
                            .testTag("router_scan_error_card")
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Warning,
                                    contentDescription = null,
                                    tint = RiskHighOrange,
                                    modifier = Modifier.size(20.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = errorState.message,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            OutlinedButton(onClick = onRefreshLan) {
                                Text("Retry")
                            }
                        }
                    }
                }
            }

            if (report == null && devices.isEmpty() && !isScanning) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(18.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(18.dp))
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Router,
                                contentDescription = null,
                                tint = ElectricCyan,
                                modifier = Modifier.size(54.dp)
                            )
                            Text(
                                text = "Inspect Router ID, Connected Devices & Bandwidth Load",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Run a quick LAN sweep to map your router IP/MAC, connected device names, live duration, range in meters & feet, open ports, and threats.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Button(
                                onClick = onRefreshLan,
                                enabled = !isScanning,
                                modifier = Modifier.testTag("empty_scan_router_button")
                            ) {
                                Text("Scan Router & Devices Now")
                            }
                        }
                    }
                }
                return@LazyColumn
            }

            // Router Hardware & Network Telemetry Hero Card (when full report is ready)
            if (report != null) {
                item {
                    RouterDetailsHeroCard(
                        report = report,
                        deviceCount = devices.size,
                        onAuditRouter = {
                            val gw = report.wifiFingerprint?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }
                                ?: report.resolvedTargetIp
                            onScanTarget(gw, ScanProfile.ROUTER)
                        }
                    )
                }
            }

            // Interactive LAN Proximity & Bandwidth Mini-Map (stays visible during scans & partial results)
            if (devices.isNotEmpty() || isScanning) {
                item {
                    LanProximityMapCard(
                        devices = devices,
                        routerSsid = report?.wifiFingerprint?.ssid?.ifBlank { "LAN" } ?: "LAN",
                        expanded = showProximityMap,
                        onToggleExpand = { showProximityMap = !showProximityMap },
                        onSelectDevice = { inspectedDevice = it }
                    )
                }
            }

            // Filter & Search Bar for Connected Devices
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Connected Devices (${filteredDevices.size}/${devices.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        val threatDevs = devices.count { it.potentialThreats.isNotEmpty() }
                        if (threatDevs > 0) {
                            Text(
                                text = "$threatDevs w/ Threats",
                                style = MaterialTheme.typography.labelMedium,
                                color = RiskHighOrange,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text("Search device name, IP, MAC, or vendor...") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("connected_devices_search"),
                        shape = RoundedCornerShape(12.dp)
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val appleCount = devices.count {
                            it.deviceName.contains("iphone", true) ||
                                it.deviceName.contains("ipad", true) ||
                                it.deviceName.contains("mac", true) ||
                                it.vendor.contains("apple", true)
                        }
                        val androidCount = devices.count {
                            it.osGuess.contains("android", true) || it.deviceType.contains("android", true)
                        }
                        listOf(
                            "ALL" to "All (${devices.size})",
                            "APPLE" to "Apple ($appleCount)",
                            "ANDROID" to "Android ($androidCount)",
                            "THREATS" to "Threats (${devices.count { it.potentialThreats.isNotEmpty() }})",
                            "HEAVY" to "High Load",
                            "PORTS" to "Open Ports (${devices.count { it.openPorts.isNotEmpty() }})"
                        ).forEach { (key, label) ->
                            FilterChip(
                                selected = filterMode == key,
                                onClick = { filterMode = key },
                                label = { Text(label) }
                            )
                        }
                    }
                }
            }

            if (filteredDevices.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(18.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Text(
                                text = "No connected devices matched your filter. Try running a subnet scan (e.g. 192.168.1.0/24) or tapping Scan LAN.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                itemsIndexed(filteredDevices, key = { idx, it -> "${idx}_${it.ip}|${it.mac}" }) { _, device ->
                    ConnectedDeviceCard(
                        device = device,
                        nowMs = nowMs,
                        onClick = { inspectedDevice = device }
                    )
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    inspectedDevice?.let { device ->
        ModalBottomSheet(onDismissRequest = { inspectedDevice = null }) {
            ConnectedDeviceInspectorSheet(
                device = device,
                nowMs = nowMs,
                onDeepScan = {
                    val targetIp = device.ip
                    inspectedDevice = null
                    onScanTarget(targetIp, ScanProfile.STANDARD)
                },
                onClose = { inspectedDevice = null }
            )
        }
    }
}

@Composable
private fun RouterDetailsHeroCard(
    report: ScanReport,
    deviceCount: Int,
    onAuditRouter: () -> Unit
) {
    val wifi = report.wifiFingerprint
    val router = report.routerAudit
    val gatewayIp = wifi?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }
        ?: router?.gatewayIp?.takeIf { it.isNotBlank() }
        ?: "Unavailable"
    val routerBssid = wifi?.bssid?.takeIf { it.isNotBlank() && it != "N/A" } ?: "Protected (Check Location/GPS)"
    val distMeters = wifi?.estimatedDistanceMeters?.takeIf { it > 0.0 } ?: 0.0
    val distFeet = NetworkTelemetryHelper.metersToFeet(distMeters)
    val rxKbps = (wifi?.localRxBytesPerSec ?: 0L) / 1024L
    val txKbps = (wifi?.localTxBytesPerSec ?: 0L) / 1024L

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, ElectricCyan.copy(alpha = 0.5f), RoundedCornerShape(18.dp))
            .testTag("router_details_card")
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = Icons.Default.Router,
                        contentDescription = null,
                        tint = ElectricCyan,
                        modifier = Modifier.size(28.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = router?.vendorGuess?.takeIf { it.isNotBlank() } ?: "Gateway Router",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "IP: $gatewayIp • SSID: ${wifi?.ssid ?: "LAN"}",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = ElectricCyan
                        )
                    }
                }
                OutlinedButton(
                    onClick = onAuditRouter,
                    modifier = Modifier.testTag("audit_router_ports_button")
                ) {
                    Text("Audit Router")
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MetricPill(
                    label = "Router Range",
                    value = if (distMeters > 0.0) {
                        String.format(Locale.US, "%.1f m (%.1f ft)", distMeters, distFeet)
                    } else "LAN Connected"
                )
                MetricPill(
                    label = "Signal / Band",
                    value = when {
                        wifi?.connected != true -> "Offline/Cell"
                        wifi.rssiDbm < 0 && wifi.bandLabel != "Unknown" -> "${wifi.rssiDbm} dBm • ${wifi.bandLabel}"
                        wifi.rssiDbm < 0 -> "${wifi.rssiDbm} dBm"
                        wifi.bandLabel != "Unknown" -> "OS Redacted • ${wifi.bandLabel}"
                        else -> "Signal Redacted"
                    }
                )
                MetricPill(
                    label = "Link / Nodes",
                    value = "${wifi?.linkSpeedMbps ?: 0} Mbps • $deviceCount Nodes"
                )
                MetricPill(
                    label = "This Phone Rate",
                    value = "↓${rxKbps} ↑${txKbps} KB/s"
                )
            }

            RouterDetailLine("Router Device ID (BSSID)", routerBssid)
            val secChannelText = buildString {
                append(wifi?.securityType ?: "Unknown")
                if ((wifi?.channel ?: 0) > 0) append(" • Ch ${wifi?.channel}")
            }
            RouterDetailLine("Router Security", secChannelText)
            if (!wifi?.subnetMask.isNullOrBlank()) {
                RouterDetailLine("Local Interface / Subnet", wifi?.subnetMask.orEmpty())
            }
            if (!wifi?.dnsServers.isNullOrEmpty()) {
                RouterDetailLine("Assigned DNS Servers", wifi?.dnsServers?.joinToString().orEmpty())
            }
            if (router != null) {
                RouterDetailLine(
                    "Admin Portal & Firmware",
                    if (router.adminReachable) {
                        "${router.pageTitle} (${router.serverBanner}) • FW ${router.firmwareHint}"
                    } else {
                        "Filtered/Closed on 80/443/8080/8443"
                    }
                )
                RouterDetailLine(
                    "UPnP / Forwarding",
                    if (router.upnpEnabled) "ENABLED (Review port mappings)" else "Not advertising"
                )
            }
            if (report.rootPrivilegedUsed) {
                Text(
                    text = "Root Kernel Mode: Full ARP/Neighbor MAC table active",
                    style = MaterialTheme.typography.labelSmall,
                    color = RiskLowGreen,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

@Composable
private fun ConnectedDeviceCard(
    device: ConnectedDeviceDetail,
    nowMs: Long,
    onClick: () -> Unit
) {
    val durationText = if (device.firstSeenMillis > 0L) {
        val durationMs = (nowMs - device.firstSeenMillis).coerceAtLeast(1000L)
        NetworkTelemetryHelper.formatDuration(durationMs)
    } else {
        "Live discovery"
    }
    val distMeters = device.estimatedDistanceMeters
    val distFeet = NetworkTelemetryHelper.metersToFeet(distMeters)
    val loadColor = when {
        device.connectionEatScore >= 70 -> RiskHighOrange
        device.connectionEatScore >= 40 -> RiskMediumYellow
        else -> ElectricCyan
    }
    val riskColor = if (device.isRouter) ElectricCyan else riskColorForScore(device.riskScore)

    val animatedLoad by animateFloatAsState(
        targetValue = (device.connectionEatScore / 100f).coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 480, easing = FastOutSlowInEasing),
        label = "device_load_${device.ip}"
    )

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(
                width = if (device.isRouter || (device.potentialThreats.isNotEmpty() && !device.isThisDevice)) 1.3.dp else 1.dp,
                color = when {
                    device.isRouter -> ElectricCyan.copy(alpha = 0.65f)
                    device.potentialThreats.isNotEmpty() && !device.isThisDevice -> RiskHighOrange.copy(alpha = 0.7f)
                    else -> MaterialTheme.colorScheme.outline
                },
                shape = RoundedCornerShape(16.dp)
            )
            .clickable { onClick() }
            .testTag("connected_device_card_${device.ip}")
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .background(riskColor.copy(alpha = 0.14f), CircleShape),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = iconForDeviceType(device.deviceType),
                            contentDescription = device.deviceType,
                            tint = riskColor,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = device.deviceName,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = buildString {
                                append(device.ip)
                                if (device.mac.isNotBlank()) append(" • ${device.mac}")
                            },
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = ElectricCyan
                        )
                        Text(
                            text = "${device.deviceType} • ${device.vendor}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Column(horizontalAlignment = Alignment.End) {
                    RiskLevelBadge(riskLevel = RiskLevel.fromScore(device.riskScore))
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "${device.openPorts.size} ports • ${device.potentialThreats.size} threats",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (device.potentialThreats.isNotEmpty()) RiskHighOrange else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Model, OS & Private MAC Badges
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (device.modelGuess.isNotBlank()) {
                    Text(
                        text = device.modelGuess,
                        style = MaterialTheme.typography.labelSmall,
                        color = ElectricCyan,
                        modifier = Modifier
                            .background(ElectricCyan.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
                if (device.osGuess.isNotBlank() && device.osGuess != "Unknown") {
                    Text(
                        text = device.osGuess,
                        style = MaterialTheme.typography.labelSmall,
                        color = RiskLowGreen,
                        modifier = Modifier
                            .background(RiskLowGreen.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
                if (device.isRandomizedMac) {
                    Text(
                        text = "Private MAC",
                        style = MaterialTheme.typography.labelSmall,
                        color = RiskMediumYellow,
                        modifier = Modifier
                            .background(RiskMediumYellow.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
                if (device.openPorts.isNotEmpty()) {
                    Text(
                        text = "Ports: ${device.openPorts.take(4).joinToString(",") { ":${it.port}" }}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(6.dp))
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Timer, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = "Seen: $durationText",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Sensors, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = when {
                            device.isThisDevice -> "0.0 m (0.0 ft) • Local"
                            distMeters > 0.0 -> String.format(Locale.US, "~%.1f m (%.1f ft)", distMeters, distFeet)
                            device.rttMs > 0L -> "${device.rttMs} ms RTT"
                            else -> "Passive ARP"
                        },
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                val showLoadBar = device.isThisDevice || device.connectionEatScore > 0
                val metricPrefix = when {
                    device.isRouter -> "Role"
                    device.isThisDevice -> "Traffic Rate"
                    else -> "Service Exposure"
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Speed, contentDescription = null, tint = loadColor, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = "$metricPrefix: ${device.connectionEatLevel}",
                            style = MaterialTheme.typography.labelSmall,
                            color = loadColor,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (showLoadBar) {
                        Text(
                            text = if (device.isThisDevice) "${device.connectionEatScore}%" else "${device.connectionEatScore}/100",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = loadColor
                        )
                    }
                }
                if (showLoadBar) {
                    LinearProgressIndicator(
                        progress = { animatedLoad },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = loadColor,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant
                    )
                }
                Text(
                    text = device.estimatedActivityNote,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun ConnectedDeviceInspectorSheet(
    device: ConnectedDeviceDetail,
    nowMs: Long,
    onDeepScan: () -> Unit,
    onClose: () -> Unit
) {
    val sdf = remember { SimpleDateFormat("MMM dd, HH:mm:ss", Locale.US) }
    val duration = NetworkTelemetryHelper.formatDuration(nowMs - device.firstSeenMillis)
    val distMeters = device.estimatedDistanceMeters
    val distFeet = NetworkTelemetryHelper.metersToFeet(distMeters)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = device.deviceName,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${device.ip} • ${device.deviceType}",
                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = ElectricCyan
                )
            }
            RiskLevelBadge(riskLevel = RiskLevel.fromScore(device.riskScore))
        }

        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                RouterDetailLine("MAC Address / ID", device.mac.ifBlank { "OS Restricted (Grant Root/Location)" })
                if (device.isRandomizedMac) {
                    RouterDetailLine("Privacy MAC", "Randomized Private Wi-Fi Address (iOS/Android)")
                }
                if (device.modelGuess.isNotBlank()) {
                    RouterDetailLine("Hardware Model Guess", device.modelGuess)
                }
                RouterDetailLine("Hardware Vendor", device.vendor)
                RouterDetailLine("OS / Firmware", device.osGuess)
                RouterDetailLine(
                    "Discovery Method",
                    if (device.rttMs > 0L) "${device.reachableVia} (${device.rttMs} ms RTT)" else device.reachableVia
                )
                RouterDetailLine(
                    "First Seen",
                    if (device.firstSeenMillis > 0L) sdf.format(Date(device.firstSeenMillis)) else "Live scan session"
                )
                RouterDetailLine(
                    "Observed Duration",
                    if (device.firstSeenMillis > 0L) duration else "Scanning now..."
                )
                RouterDetailLine(
                    "RF Range Estimate",
                    when {
                        device.isThisDevice -> "0.0 m / 0.0 ft (This Device)"
                        distMeters > 0.0 -> String.format(Locale.US, "~%.2f m (%.2f ft) via %s", distMeters, distFeet, device.distanceSource)
                        else -> device.distanceSource.ifBlank { "No RF RSSI (LAN peer)" }
                    }
                )
                val profileValue = when {
                    device.isRouter -> device.connectionEatLevel
                    device.isThisDevice -> "${device.connectionEatLevel} (${device.connectionEatScore}%)"
                    device.connectionEatScore > 0 -> "${device.connectionEatLevel} (${device.connectionEatScore}/100)"
                    else -> device.connectionEatLevel
                }
                RouterDetailLine("Activity / Services", profileValue)
                RouterDetailLine("Traffic Profile", device.estimatedActivityNote)
            }
        }

        Text(
            text = "Open Ports (${device.openPorts.size})",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = ElectricCyan
        )
        if (device.openPorts.isEmpty()) {
            Text(
                text = "No open ports cached yet. Tap 'Scan Ports & Threats Now' to run a deep 100-port scan on ${device.ip}.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                device.openPorts.forEach { p ->
                    AssistChip(
                        onClick = {},
                        label = {
                            Text(
                                text = "${p.port}/${p.service}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                            )
                        }
                    )
                }
            }
            device.openPorts.filter { it.banner.isNotBlank() }.take(5).forEach { p ->
                Text(
                    text = ":${p.port} banner -> ${p.banner}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Text(
            text = "Potential Threats (${device.potentialThreats.size})",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = if (device.potentialThreats.isNotEmpty()) RiskCriticalRed else RiskLowGreen
        )
        if (device.potentialThreats.isEmpty()) {
            Text(
                text = "No obvious high-risk exposures detected from current telemetry.",
                style = MaterialTheme.typography.bodySmall,
                color = RiskLowGreen
            )
        } else {
            device.potentialThreats.forEach { threat ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(RiskCriticalRed.copy(alpha = 0.08f), RoundedCornerShape(8.dp))
                        .padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Default.Warning, contentDescription = null, tint = RiskHighOrange, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(threat, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = onDeepScan,
                modifier = Modifier
                    .weight(1f)
                    .testTag("device_deep_scan_button")
            ) {
                Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Scan Ports & Threats Now")
            }
            TextButton(onClick = onClose) {
                Text("Close")
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun MetricPill(label: String, value: String) {
    Column(
        modifier = Modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
            .padding(horizontal = 10.dp, vertical = 6.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            color = Color.Unspecified,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun RouterDetailLine(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = "$label: ",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall
        )
    }
}

private fun iconForDeviceType(type: String): ImageVector = when {
    "Router" in type -> Icons.Default.Router
    "Printer" in type -> Icons.Default.Print
    "Media" in type || "TV" in type -> Icons.Default.CastConnected
    "Phone" in type || "Android" in type -> Icons.Default.Smartphone
    "PC" in type || "Server" in type -> Icons.Default.Computer
    "IoT" in type -> Icons.Default.NetworkCheck
    else -> Icons.Default.Devices
}

@Composable
private fun LanProximityMapCard(
    devices: List<ConnectedDeviceDetail>,
    routerSsid: String,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onSelectDevice: (ConnectedDeviceDetail) -> Unit
) {
    val infinite = rememberInfiniteTransition(label = "lan_mini_map")
    val sonar by infinite.animateFloat(
        initialValue = 0.1f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(tween(2200, easing = LinearEasing), RepeatMode.Restart),
        label = "lan_sonar"
    )
    val packet by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1500, easing = LinearEasing), RepeatMode.Restart),
        label = "lan_packet"
    )

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, ElectricCyan.copy(alpha = 0.4f), RoundedCornerShape(18.dp))
            .testTag("lan_proximity_map_card")
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleExpand() },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Sensors, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Column {
                        Text(
                            text = "Live LAN Proximity & Load Map",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${devices.size} connected nodes • Tap any node on map for telemetry",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Text(
                    text = if (expanded) "Hide Map" else "Show Map",
                    style = MaterialTheme.typography.labelMedium,
                    color = ElectricCyan,
                    fontWeight = FontWeight.SemiBold
                )
            }

            AnimatedVisibility(visible = expanded) {
                val textMeasurer = rememberTextMeasurer()
                val labelColor = MaterialTheme.colorScheme.onSurface
                val subColor = MaterialTheme.colorScheme.onSurfaceVariant
                val ringColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                val bgSurface = MaterialTheme.colorScheme.surfaceVariant
                var canvasSize by remember { mutableStateOf(IntSize.Zero) }

                val routerDev = remember(devices) { devices.firstOrNull { it.isRouter } }
                val peers = remember(devices) { devices.filter { !it.isRouter } }

                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(255.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(bgSurface.copy(alpha = 0.45f))
                        .onSizeChanged { canvasSize = it }
                        .pointerInput(devices) {
                            detectTapGestures { tapOffset ->
                                val cx = canvasSize.width / 2f
                                val cy = canvasSize.height / 2f
                                val maxR = (minOf(canvasSize.width, canvasSize.height) / 2f - 32.dp.toPx()).coerceAtLeast(40f)
                                if (routerDev != null && hypot(tapOffset.x - cx, tapOffset.y - cy) <= 26.dp.toPx()) {
                                    onSelectDevice(routerDev)
                                    return@detectTapGestures
                                }
                                val count = peers.size.coerceAtLeast(1)
                                peers.forEachIndexed { idx, dev ->
                                    val angle = (2.0 * PI * idx / count) - (PI / 2.0)
                                    val frac = if (dev.estimatedDistanceMeters > 0.0) {
                                        ((dev.estimatedDistanceMeters.coerceIn(1.5, 28.0) / 28.0) * 0.68 + 0.28).toFloat()
                                    } else {
                                        if (idx % 2 == 0) 0.58f else 0.82f
                                    }
                                    val nx = cx + (cos(angle) * maxR * frac).toFloat()
                                    val ny = cy + (sin(angle) * maxR * frac).toFloat()
                                    if (hypot(tapOffset.x - nx, tapOffset.y - ny) <= 28.dp.toPx()) {
                                        onSelectDevice(dev)
                                        return@detectTapGestures
                                    }
                                }
                            }
                        }
                ) {
                    val center = Offset(size.width / 2f, size.height / 2f)
                    val maxR = (minOf(size.width, size.height) / 2f - 32.dp.toPx()).coerceAtLeast(40f)

                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(ElectricCyan.copy(alpha = 0.14f), Color.Transparent),
                            center = center,
                            radius = maxR
                        ),
                        radius = maxR,
                        center = center
                    )

                    listOf(0.35f to "3m / Near", 0.68f to "12m / LAN", 1.0f to "25m+ / Peer").forEach { (f, tag) ->
                        val r = maxR * f
                        drawCircle(
                            color = ringColor,
                            radius = r,
                            center = center,
                            style = Stroke(width = 1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f)))
                        )
                        val t = textMeasurer.measure(tag, TextStyle(color = subColor.copy(alpha = 0.7f), fontSize = 8.sp, fontFamily = JetBrainsMonoFontFamily))
                        drawText(t, topLeft = Offset(center.x - t.size.width / 2f, center.y - r - t.size.height))
                    }

                    // Sonar ripple
                    drawCircle(
                        color = ElectricCyan.copy(alpha = (1f - sonar) * 0.35f),
                        radius = maxR * sonar,
                        center = center,
                        style = Stroke(width = 2.dp.toPx())
                    )

                    val count = peers.size.coerceAtLeast(1)
                    peers.forEachIndexed { idx, dev ->
                        val angle = (2.0 * PI * idx / count) - (PI / 2.0)
                        val frac = if (dev.estimatedDistanceMeters > 0.0) {
                            ((dev.estimatedDistanceMeters.coerceIn(1.5, 28.0) / 28.0) * 0.68 + 0.28).toFloat()
                        } else {
                            if (idx % 2 == 0) 0.58f else 0.82f
                        }
                        val nx = center.x + (cos(angle) * maxR * frac).toFloat()
                        val ny = center.y + (sin(angle) * maxR * frac).toFloat()
                        val nPos = Offset(nx, ny)
                        val nodeColor = if (dev.isThisDevice) ElectricCyan else riskColorForScore(dev.riskScore)

                        drawLine(nodeColor.copy(alpha = 0.45f), center, nPos, strokeWidth = 1.4.dp.toPx())

                        // Traveling data dot
                        val p = ((idx * 0.19f) + packet) % 1f
                        val px = center.x + (nx - center.x) * p
                        val py = center.y + (ny - center.y) * p
                        drawCircle(nodeColor, radius = 2.4.dp.toPx(), center = Offset(px, py))

                        // Load ring
                        val nodeR = 11.dp.toPx()
                        if (dev.connectionEatScore > 25) {
                            val lr = nodeR + 3.dp.toPx()
                            drawArc(
                                color = nodeColor.copy(alpha = 0.75f),
                                startAngle = -90f,
                                sweepAngle = (dev.connectionEatScore.coerceIn(0, 100) / 100f) * 360f,
                                useCenter = false,
                                topLeft = Offset(nx - lr, ny - lr),
                                size = Size(lr * 2f, lr * 2f),
                                style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round)
                            )
                        }

                        drawCircle(color = bgSurface, radius = nodeR, center = nPos)
                        drawCircle(color = nodeColor.copy(alpha = 0.25f), radius = nodeR, center = nPos)
                        drawCircle(color = nodeColor, radius = nodeR, center = nPos, style = Stroke(width = 1.8.dp.toPx()))

                        val shortName = if (dev.isThisDevice) "YOU" else dev.deviceName.take(12)
                        val labelLayout = textMeasurer.measure(
                            shortName,
                            TextStyle(color = labelColor, fontSize = 8.5.sp, fontWeight = FontWeight.SemiBold)
                        )
                        drawRoundRect(
                            color = bgSurface.copy(alpha = 0.9f),
                            topLeft = Offset(nx - labelLayout.size.width / 2f - 4f, ny + nodeR + 2f),
                            size = Size(labelLayout.size.width + 8f, labelLayout.size.height + 2f),
                            cornerRadius = CornerRadius(4f, 4f)
                        )
                        drawText(labelLayout, topLeft = Offset(nx - labelLayout.size.width / 2f, ny + nodeR + 3f))
                    }

                    // Center Gateway Hub
                    drawCircle(color = ElectricCyan.copy(alpha = 0.28f), radius = 19.dp.toPx(), center = center)
                    drawCircle(color = ElectricCyan, radius = 14.dp.toPx(), center = center)
                    val gwLayout = textMeasurer.measure(
                        routerSsid.take(10),
                        TextStyle(color = ElectricCyan, fontSize = 9.sp, fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold)
                    )
                    drawText(gwLayout, topLeft = Offset(center.x - gwLayout.size.width / 2f, center.y + 18.dp.toPx()))
                }
            }
        }
    }
}
