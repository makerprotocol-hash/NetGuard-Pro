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
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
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
import androidx.compose.material.icons.filled.CenterFocusStrong
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Sensors
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.ZoomIn
import androidx.compose.material.icons.filled.ZoomOut
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateMapOf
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChanged
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.DiscoveredHost
import com.example.model.RiskLevel
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.scanner.NetworkTelemetryHelper
import com.example.ui.AppStrings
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
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin

private enum class TopologyLayoutMode(val label: String) {
    ORBIT("Orbit"),
    RANGE("Range (m/ft)"),
    RISK("Risk Rings")
}

private enum class TopologyGlyph {
    ROUTER, PHONE, PC, TV_MEDIA, PRINTER, IOT, GENERIC
}

private data class TopologyNode(
    val id: String,
    val label: String,
    val ip: String,
    val mac: String,
    val role: String,
    val vendor: String,
    val modelGuess: String,
    val osGuess: String,
    val openPorts: List<Int>,
    val riskScore: Int,
    val isHub: Boolean = false,
    val isThisDevice: Boolean = false,
    val isRandomizedMac: Boolean = false,
    val estimatedDistanceMeters: Double = 0.0,
    val connectionEatScore: Int = 0,
    val connectionEatLevel: String = "Passive Host",
    val firstSeenMillis: Long = 0L,
    val rttMs: Long = 0L,
    val potentialThreats: List<String> = emptyList(),
    val activityNote: String = "",
    val glyph: TopologyGlyph = TopologyGlyph.GENERIC
)

@Composable
fun TopologyScreen(
    strings: AppStrings,
    report: ScanReport?,
    scanState: ScanExecutionState = ScanExecutionState.Idle,
    cachedHosts: List<DiscoveredHost> = emptyList(),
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

    val isScanning = scanState is ScanExecutionState.Scanning
    val scanningState = scanState as? ScanExecutionState.Scanning
    val errorState = scanState as? ScanExecutionState.Error

    var layoutMode by rememberSaveable { mutableStateOf(TopologyLayoutMode.ORBIT) }
    var filterCategory by rememberSaveable { mutableStateOf("ALL") }

    val allNodes = remember(
        report?.localId,
        report?.timestampMillis,
        report?.connectedDevices?.size,
        scanningState?.discoveredHosts?.size,
        cachedHosts.size,
        isScanning
    ) {
        buildTopologyNodes(report, scanningState, cachedHosts)
    }

    val visibleNodes = remember(allNodes, filterCategory) {
        if (filterCategory == "ALL") {
            allNodes
        } else {
            allNodes.filter { n ->
                if (n.isHub) true else when (filterCategory) {
                    "APPLE" -> n.label.contains("iphone", true) ||
                        n.label.contains("ipad", true) ||
                        n.label.contains("mac", true) ||
                        n.vendor.contains("apple", true) ||
                        n.osGuess.contains("iOS", true) ||
                        n.osGuess.contains("macOS", true)
                    "ANDROID" -> n.osGuess.contains("android", true) ||
                        n.role.contains("android", true) ||
                        n.vendor.contains("samsung", true) ||
                        n.vendor.contains("google", true) ||
                        n.vendor.contains("xiaomi", true)
                    "IOT" -> n.glyph == TopologyGlyph.TV_MEDIA ||
                        n.glyph == TopologyGlyph.PRINTER ||
                        n.glyph == TopologyGlyph.IOT
                    "THREATS" -> n.potentialThreats.isNotEmpty() || n.riskScore >= 40
                    "HEAVY" -> n.connectionEatScore >= 45
                    else -> true
                }
            }
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 900.dp)
                .fillMaxSize()
        ) {
            // Header + Controls
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = strings.topologyTitle,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (allNodes.isEmpty()) {
                            "Interactive LAN topology & connected device map"
                        } else {
                            "${visibleNodes.size} mapped nodes • Drag nodes, pinch/zoom, tap for telemetry"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isScanning) ElectricCyan else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = onRefreshLan,
                        enabled = !isScanning,
                        modifier = Modifier.testTag("topology_refresh_lan")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = "Scan LAN devices",
                            tint = if (isScanning) MaterialTheme.colorScheme.onSurfaceVariant else ElectricCyan
                        )
                    }
                    if (allNodes.isNotEmpty()) {
                        IconButton(
                            onClick = { /* handled below via state hoisted cleanly */ },
                            enabled = false,
                            modifier = Modifier.size(0.dp)
                        ) {}
                    }
                }
            }

            if (scanningState != null) {
                val animProg by animateFloatAsState(
                    targetValue = scanningState.progress.coerceIn(0f, 1f),
                    animationSpec = tween(durationMillis = 300, easing = FastOutSlowInEasing),
                    label = "topo_scan_prog"
                )
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp)
                        .border(1.dp, ElectricCyan.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = scanningState.phaseLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = ElectricCyan
                            )
                            Text(
                                text = "${scanningState.discoveredHosts.size} nodes • ${(animProg * 100).toInt()}%",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = RiskLowGreen
                            )
                        }
                        LinearProgressIndicator(
                            progress = { animProg },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(RoundedCornerShape(2.dp)),
                            color = ElectricCyan
                        )
                    }
                }
            }

            if (errorState != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.12f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp)
                        .border(1.dp, RiskCriticalRed.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                        .testTag("topology_error_banner")
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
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
                                modifier = Modifier.size(18.dp)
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

            if (allNodes.isEmpty()) {
                Spacer(Modifier.height(12.dp))
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(20.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(20.dp))
                ) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.padding(24.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Hub,
                                contentDescription = null,
                                tint = ElectricCyan,
                                modifier = Modifier.size(64.dp)
                            )
                            Text(
                                text = "Live Network Topology Map",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = strings.emptyTopology,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center
                            )
                            Button(
                                onClick = onRefreshLan,
                                enabled = !isScanning,
                                modifier = Modifier.testTag("topology_scan_now_button")
                            ) {
                                Icon(Icons.Default.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Discover Connected Devices Now")
                            }
                        }
                    }
                }
                return@Column
            }

            val graphKey = "${report?.localId}_${layoutMode.name}_${visibleNodes.size}"
            val nodeOffsets = remember(graphKey) {
                mutableStateMapOf<String, Offset>().apply {
                    val peripherals = visibleNodes.filter { !it.isHub }
                    visibleNodes.firstOrNull { it.isHub }?.let { hub ->
                        put(hub.id, Offset.Zero)
                    }
                    val count = peripherals.size.coerceAtLeast(1)
                    peripherals.forEachIndexed { idx, node ->
                        val angle = (2.0 * PI * idx / count) - (PI / 2.0)
                        val ringRadius = when (layoutMode) {
                            TopologyLayoutMode.ORBIT -> {
                                when {
                                    count <= 6 -> 195f
                                    idx % 3 == 0 -> 170f
                                    idx % 3 == 1 -> 265f
                                    else -> 345f
                                }
                            }
                            TopologyLayoutMode.RANGE -> {
                                if (node.estimatedDistanceMeters > 0.0) {
                                    val dist = node.estimatedDistanceMeters.coerceIn(1.0, 35.0).toFloat()
                                    125f + (dist / 35f) * 235f
                                } else {
                                    if (idx % 2 == 0) 275f else 335f
                                }
                            }
                            TopologyLayoutMode.RISK -> {
                                when {
                                    node.riskScore >= 61 -> 150f
                                    node.riskScore >= 31 -> 240f
                                    else -> 325f
                                }
                            }
                        }
                        put(
                            node.id,
                            Offset(
                                x = (cos(angle) * ringRadius).toFloat(),
                                y = (sin(angle) * ringRadius).toFloat()
                            )
                        )
                    }
                }
            }

            var zoom by remember(report?.localId) { mutableFloatStateOf(1f) }
            var panOffset by remember(report?.localId) { mutableStateOf(Offset.Zero) }
            var canvasSize by remember { mutableStateOf(IntSize.Zero) }
            var selectedNodeId by remember(report?.localId) { mutableStateOf<String?>(null) }

            // Layout Mode + Zoom Toolbar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TopologyLayoutMode.entries.forEach { mode ->
                    FilterChip(
                        selected = layoutMode == mode,
                        onClick = { layoutMode = mode },
                        label = { Text(mode.label, style = MaterialTheme.typography.labelSmall) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = ElectricCyan.copy(alpha = 0.22f),
                            selectedLabelColor = ElectricCyan
                        )
                    )
                }
                Spacer(Modifier.width(4.dp))
                IconButton(
                    onClick = { zoom = (zoom * 1.2f).coerceIn(0.42f, 3.0f) },
                    modifier = Modifier.size(36.dp).testTag("topology_zoom_in")
                ) {
                    Icon(Icons.Default.ZoomIn, contentDescription = "Zoom in", tint = ElectricCyan, modifier = Modifier.size(20.dp))
                }
                IconButton(
                    onClick = { zoom = (zoom / 1.2f).coerceIn(0.42f, 3.0f) },
                    modifier = Modifier.size(36.dp).testTag("topology_zoom_out")
                ) {
                    Icon(Icons.Default.ZoomOut, contentDescription = "Zoom out", tint = ElectricCyan, modifier = Modifier.size(20.dp))
                }
                IconButton(
                    onClick = {
                        zoom = 1f
                        panOffset = Offset.Zero
                    },
                    modifier = Modifier.size(36.dp).testTag("topology_reset_view")
                ) {
                    Icon(Icons.Default.CenterFocusStrong, contentDescription = "Reset graph view", modifier = Modifier.size(20.dp))
                }
            }

            // Category Filters + Risk Legend
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(bottom = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(
                    "ALL" to "All (${allNodes.size})",
                    "APPLE" to "Apple",
                    "ANDROID" to "Android",
                    "IOT" to "TV/IoT",
                    "THREATS" to "Threats",
                    "HEAVY" to "Heavy Load"
                ).forEach { (key, label) ->
                    FilterChip(
                        selected = filterCategory == key,
                        onClick = { filterCategory = key },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
                LegendDot(color = ElectricCyan, label = "Router")
                LegendDot(color = RiskLowGreen, label = "Low")
                LegendDot(color = RiskMediumYellow, label = "Med")
                LegendDot(color = RiskHighOrange, label = "High")
                LegendDot(color = RiskCriticalRed, label = "Crit")
            }

            val textMeasurer = rememberTextMeasurer()
            val labelTextColor = MaterialTheme.colorScheme.onSurface
            val subTextColor = MaterialTheme.colorScheme.onSurfaceVariant
            val gridLineColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.24f)
            val cardBg = MaterialTheme.colorScheme.surface
            val surfaceVariantBg = MaterialTheme.colorScheme.surfaceVariant

            val pulseTransition = rememberInfiniteTransition(label = "topology_pulse")
            val hubPulse by pulseTransition.animateFloat(
                initialValue = 0.1f,
                targetValue = 1.0f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 2400, easing = LinearEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "hub_pulse"
            )
            val hubPulse2 by pulseTransition.animateFloat(
                initialValue = 0.1f,
                targetValue = 1.0f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 2400, delayMillis = 1200, easing = LinearEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "hub_pulse_2"
            )
            val packetFlow by pulseTransition.animateFloat(
                initialValue = 0f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 1800, easing = LinearEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "packet_flow"
            )
            val reticleBreath by pulseTransition.animateFloat(
                initialValue = 0.85f,
                targetValue = 1.18f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 850, easing = FastOutSlowInEasing),
                    repeatMode = RepeatMode.Reverse
                ),
                label = "reticle_breath"
            )

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(cardBg, RoundedCornerShape(18.dp))
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(18.dp))
            ) {
                Canvas(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("topology_canvas")
                        .onSizeChanged { canvasSize = it }
                        .pointerInput(graphKey) {
                            awaitEachGesture {
                                val firstDown = awaitFirstDown(requireUnconsumed = false)
                                val center = Offset(canvasSize.width / 2f, canvasSize.height / 2f)
                                val downGraphPos = (firstDown.position - center - panOffset) / zoom

                                var draggedNodeId: String? = null
                                var minDist = Float.MAX_VALUE
                                val hitRadius = 52f / zoom.coerceAtLeast(0.5f)
                                visibleNodes.forEach { n ->
                                    val pos = nodeOffsets[n.id] ?: Offset.Zero
                                    val dist = hypot(downGraphPos.x - pos.x, downGraphPos.y - pos.y)
                                    if (dist <= hitRadius && dist < minDist) {
                                        minDist = dist
                                        draggedNodeId = n.id
                                    }
                                }

                                var totalDragDist = 0f
                                var multiTouchActive = false

                                do {
                                    val event = awaitPointerEvent()
                                    val pressedCount = event.changes.count { it.pressed }
                                    if (pressedCount > 1) {
                                        multiTouchActive = true
                                        draggedNodeId = null
                                        val zoomDelta = event.calculateZoom()
                                        val panDelta = event.calculatePan()
                                        val centroid = event.calculateCentroid(useCurrent = false)
                                        val oldZoom = zoom
                                        val newZoom = (zoom * zoomDelta).coerceIn(0.42f, 3.0f)
                                        if (centroid != Offset.Unspecified) {
                                            val zoomRatio = newZoom / oldZoom
                                            panOffset = (panOffset + panDelta) * zoomRatio +
                                                (centroid - center) * (1f - zoomRatio)
                                        } else {
                                            panOffset += panDelta
                                        }
                                        zoom = newZoom
                                        event.changes.forEach { if (it.positionChanged()) it.consume() }
                                    } else if (pressedCount == 1 && !multiTouchActive) {
                                        val change = event.changes.first()
                                        val delta = change.position - change.previousPosition
                                        totalDragDist += hypot(delta.x, delta.y)
                                        if (totalDragDist > 6f) {
                                            if (draggedNodeId != null) {
                                                val current = nodeOffsets[draggedNodeId] ?: Offset.Zero
                                                nodeOffsets[draggedNodeId!!] = current + (delta / zoom)
                                            } else {
                                                panOffset += delta
                                            }
                                            change.consume()
                                        }
                                    }
                                } while (event.changes.any { it.pressed })

                                if (!multiTouchActive && totalDragDist <= 12f) {
                                    selectedNodeId = draggedNodeId
                                }
                            }
                        }
                ) {
                    val center = Offset(size.width / 2f, size.height / 2f)
                    val toScreen = { graphPos: Offset -> center + panOffset + (graphPos * zoom) }

                    // Subtle background coordinate grid
                    val gridStep = 64.dp.toPx() * zoom.coerceIn(0.6f, 1.5f)
                    var gx = ((center.x + panOffset.x) % gridStep)
                    while (gx < size.width) {
                        drawLine(gridLineColor.copy(alpha = 0.35f), Offset(gx, 0f), Offset(gx, size.height), 0.7f)
                        gx += gridStep
                    }
                    var gy = ((center.y + panOffset.y) % gridStep)
                    while (gy < size.height) {
                        drawLine(gridLineColor.copy(alpha = 0.35f), Offset(0f, gy), Offset(size.width, gy), 0.7f)
                        gy += gridStep
                    }

                    // Concentric range/tier rings + dual animated hub sonar waves
                    val hubNode = visibleNodes.firstOrNull { it.isHub }
                    val hubScreen = toScreen(hubNode?.let { nodeOffsets[it.id] } ?: Offset.Zero)
                    val ringRadii = when (layoutMode) {
                        TopologyLayoutMode.RANGE -> listOf(160f to "5m / 16ft", 260f to "15m / 49ft", 345f to "LAN / 30m+")
                        TopologyLayoutMode.RISK -> listOf(150f to "CRITICAL", 240f to "MEDIUM", 325f to "SAFE")
                        TopologyLayoutMode.ORBIT -> listOf(170f to "", 265f to "", 345f to "")
                    }
                    ringRadii.forEach { (r, ringTag) ->
                        val sr = r * zoom
                        drawCircle(
                            color = gridLineColor,
                            radius = sr,
                            center = hubScreen,
                            style = Stroke(
                                width = 1.dp.toPx(),
                                pathEffect = PathEffect.dashPathEffect(floatArrayOf(8f, 8f))
                            )
                        )
                        if (ringTag.isNotBlank()) {
                            val tagLayout = textMeasurer.measure(
                                text = ringTag,
                                style = TextStyle(
                                    color = subTextColor.copy(alpha = 0.7f),
                                    fontSize = 9.sp,
                                    fontFamily = JetBrainsMonoFontFamily
                                )
                            )
                            drawText(
                                textLayoutResult = tagLayout,
                                topLeft = Offset(hubScreen.x - tagLayout.size.width / 2f, hubScreen.y - sr - tagLayout.size.height - 2f)
                            )
                        }
                    }

                    // Staggered dual sonar ripples
                    drawCircle(
                        color = ElectricCyan.copy(alpha = (1f - hubPulse) * 0.28f),
                        radius = (28f + hubPulse * 330f) * zoom,
                        center = hubScreen,
                        style = Stroke(width = 2.dp.toPx())
                    )
                    drawCircle(
                        color = ElectricCyan.copy(alpha = (1f - hubPulse2) * 0.2f),
                        radius = (28f + hubPulse2 * 330f) * zoom,
                        center = hubScreen,
                        style = Stroke(width = 1.5.dp.toPx())
                    )

                    // Edges + animated traveling data packets
                    visibleNodes.filter { !it.isHub }.forEachIndexed { idx, node ->
                        val nodePos = toScreen(nodeOffsets[node.id] ?: Offset.Zero)
                        val isSelected = selectedNodeId == node.id
                        val nodeColor = if (node.isThisDevice) ElectricCyan else riskColorForScore(node.riskScore)
                        val edgeColor = nodeColor.copy(alpha = if (isSelected) 0.92f else 0.48f)

                        drawLine(
                            color = edgeColor,
                            start = hubScreen,
                            end = nodePos,
                            strokeWidth = if (isSelected) 3.2.dp.toPx() else 1.7.dp.toPx()
                        )

                        // Animated packet dot flowing along link
                        val phaseOffset = ((idx * 0.17f) + packetFlow * (if (node.connectionEatScore >= 50) 2f else 1f)) % 1f
                        val forward = idx % 2 == 0
                        val t = if (forward) phaseOffset else (1f - phaseOffset)
                        val px = hubScreen.x + (nodePos.x - hubScreen.x) * t
                        val py = hubScreen.y + (nodePos.y - hubScreen.y) * t
                        drawCircle(
                            color = nodeColor.copy(alpha = 0.35f),
                            radius = (5.5f * zoom.coerceIn(0.7f, 1.2f)).dp.toPx() * 0.6f,
                            center = Offset(px, py)
                        )
                        drawCircle(
                            color = nodeColor,
                            radius = 2.6.dp.toPx(),
                            center = Offset(px, py)
                        )
                    }

                    // Nodes + Device Glyphs + Pill Labels
                    visibleNodes.forEach { node ->
                        val pos = toScreen(nodeOffsets[node.id] ?: Offset.Zero)
                        val baseRadius = if (node.isHub) 27.dp.toPx() else 21.dp.toPx()
                        val nodeRadius = baseRadius * zoom.coerceIn(0.65f, 1.35f)
                        val color = when {
                            node.isHub -> ElectricCyan
                            node.isThisDevice -> ElectricCyan
                            else -> riskColorForScore(node.riskScore)
                        }
                        val isSelected = selectedNodeId == node.id

                        // Selected target lock reticle or High-Risk pulse aura
                        if (isSelected) {
                            drawCircle(
                                color = color.copy(alpha = 0.24f),
                                radius = (nodeRadius + 10.dp.toPx()) * reticleBreath,
                                center = pos
                            )
                            val reticleR = nodeRadius + 8.dp.toPx()
                            for (cornerAngle in listOf(45f, 135f, 225f, 315f)) {
                                drawArc(
                                    color = ElectricCyan,
                                    startAngle = cornerAngle - 16f,
                                    sweepAngle = 32f,
                                    useCenter = false,
                                    topLeft = Offset(pos.x - reticleR, pos.y - reticleR),
                                    size = Size(reticleR * 2f, reticleR * 2f),
                                    style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round)
                                )
                            }
                        } else if (!node.isHub && node.riskScore >= 61) {
                            drawCircle(
                                color = color.copy(alpha = 0.18f * reticleBreath),
                                radius = nodeRadius + 6.dp.toPx() * reticleBreath,
                                center = pos
                            )
                        }

                        // Bandwidth consumption outer progress arc for non-hub nodes
                        if (!node.isHub && node.connectionEatScore > 20) {
                            val loadR = nodeRadius + 4.dp.toPx()
                            drawArc(
                                color = color.copy(alpha = 0.72f),
                                startAngle = -90f,
                                sweepAngle = (node.connectionEatScore.coerceIn(0, 100) / 100f) * 360f,
                                useCenter = false,
                                topLeft = Offset(pos.x - loadR, pos.y - loadR),
                                size = Size(loadR * 2f, loadR * 2f),
                                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                            )
                        }

                        // Node background & ring
                        drawCircle(color = cardBg, radius = nodeRadius, center = pos)
                        drawCircle(color = color.copy(alpha = 0.2f), radius = nodeRadius, center = pos)
                        drawCircle(
                            color = color,
                            radius = nodeRadius,
                            center = pos,
                            style = Stroke(width = if (isSelected) 3.dp.toPx() else 2.dp.toPx())
                        )

                        // Draw clean device glyph inside node
                        drawDeviceGlyph(
                            glyph = if (node.isHub) TopologyGlyph.ROUTER else node.glyph,
                            center = pos,
                            radius = nodeRadius * 0.46f,
                            color = color
                        )

                        // Open port count or YOU badge at top-right of node
                        val badgeText = when {
                            node.isThisDevice -> "YOU"
                            node.openPorts.isNotEmpty() -> ":${node.openPorts.size}"
                            else -> null
                        }
                        if (badgeText != null) {
                            val badgeLayout = textMeasurer.measure(
                                text = badgeText,
                                style = TextStyle(
                                    color = cardBg,
                                    fontSize = (8.5f * zoom.coerceIn(0.8f, 1.1f)).sp,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontWeight = FontWeight.Bold
                                )
                            )
                            val bx = pos.x + nodeRadius * 0.68f
                            val by = pos.y - nodeRadius * 0.78f
                            val bw = badgeLayout.size.width + 8f
                            val bh = badgeLayout.size.height + 4f
                            drawRoundRect(
                                color = if (node.isThisDevice) ElectricCyan else color,
                                topLeft = Offset(bx - bw / 2f, by - bh / 2f),
                                size = Size(bw, bh),
                                cornerRadius = CornerRadius(8f, 8f)
                            )
                            drawText(
                                textLayoutResult = badgeLayout,
                                topLeft = Offset(bx - badgeLayout.size.width / 2f, by - badgeLayout.size.height / 2f)
                            )
                        }

                        // Primary name label pill below node
                        val primaryName = node.label.ifBlank { node.ip }.take(20)
                        val titleLayout = textMeasurer.measure(
                            text = primaryName,
                            style = TextStyle(
                                color = labelTextColor,
                                fontSize = (10.5f * zoom.coerceIn(0.75f, 1.15f)).sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        )
                        val labelY = pos.y + nodeRadius + 5.dp.toPx()
                        drawRoundRect(
                            color = surfaceVariantBg.copy(alpha = 0.88f),
                            topLeft = Offset(
                                x = pos.x - titleLayout.size.width / 2f - 6.dp.toPx(),
                                y = labelY - 1.dp.toPx()
                            ),
                            size = Size(
                                width = titleLayout.size.width + 12.dp.toPx(),
                                height = titleLayout.size.height + 2.dp.toPx()
                            ),
                            cornerRadius = CornerRadius(6.dp.toPx(), 6.dp.toPx())
                        )
                        drawText(
                            textLayoutResult = titleLayout,
                            topLeft = Offset(pos.x - titleLayout.size.width / 2f, labelY)
                        )

                        // IP + distance / model micro-label
                        val subText = buildString {
                            append(node.ip)
                            if (!node.isHub && !node.isThisDevice && node.estimatedDistanceMeters > 0.0) {
                                append(String.format(Locale.US, " • %.1fm", node.estimatedDistanceMeters))
                            }
                        }
                        if (subText.isNotBlank()) {
                            val subLayout = textMeasurer.measure(
                                text = subText.take(24),
                                style = TextStyle(
                                    color = if (isSelected) ElectricCyan else subTextColor,
                                    fontSize = (9f * zoom.coerceIn(0.75f, 1.1f)).sp,
                                    fontFamily = JetBrainsMonoFontFamily
                                )
                            )
                            drawText(
                                textLayoutResult = subLayout,
                                topLeft = Offset(
                                    x = pos.x - subLayout.size.width / 2f,
                                    y = labelY + titleLayout.size.height + 2.dp.toPx()
                                )
                            )
                        }
                    }
                }
            }

            val selectedNode = visibleNodes.firstOrNull { it.id == selectedNodeId }
            AnimatedVisibility(
                visible = selectedNode != null,
                enter = fadeIn(tween(200)) + slideInVertically(tween(240)) { it / 3 },
                exit = fadeOut(tween(150))
            ) {
                selectedNode?.let { node ->
                    Spacer(Modifier.height(8.dp))
                    TopologyNodeInspectorCard(
                        node = node,
                        nowMs = nowMs,
                        onDeepScan = {
                            if (node.ip.isNotBlank()) {
                                onScanTarget(node.ip, ScanProfile.STANDARD)
                            }
                        },
                        onClose = { selectedNodeId = null }
                    )
                }
            }
        }
    }
}

@Composable
private fun TopologyNodeInspectorCard(
    node: TopologyNode,
    nowMs: Long,
    onDeepScan: () -> Unit,
    onClose: () -> Unit
) {
    val durationText = NetworkTelemetryHelper.formatDuration((nowMs - node.firstSeenMillis).coerceAtLeast(1000L))
    val distMeters = node.estimatedDistanceMeters
    val distFeet = NetworkTelemetryHelper.metersToFeet(distMeters)
    val loadColor = when {
        node.connectionEatScore >= 70 -> RiskHighOrange
        node.connectionEatScore >= 40 -> RiskMediumYellow
        else -> ElectricCyan
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, ElectricCyan.copy(alpha = 0.65f), RoundedCornerShape(16.dp))
            .testTag("topology_node_detail_card")
    ) {
        Column(
            modifier = Modifier
                .padding(14.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = node.label.ifBlank { node.ip },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "${node.ip} • ${node.role}",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = ElectricCyan
                    )
                }
                if (!node.isHub) {
                    RiskLevelBadge(riskLevel = RiskLevel.fromScore(node.riskScore))
                }
                IconButton(onClick = onClose) {
                    Icon(Icons.Default.Close, contentDescription = "Close node details")
                }
            }

            // Hardware / OS / Private MAC chips
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (node.modelGuess.isNotBlank()) {
                    TagBadge(node.modelGuess, ElectricCyan)
                }
                if (node.osGuess.isNotBlank() && node.osGuess != "Unknown") {
                    TagBadge(node.osGuess, RiskLowGreen)
                }
                if (node.vendor.isNotBlank() && node.vendor != "Unknown Vendor") {
                    TagBadge(node.vendor, MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (node.isRandomizedMac) {
                    TagBadge("Private MAC", RiskMediumYellow)
                }
                if (node.isThisDevice) {
                    TagBadge("THIS DEVICE", ElectricCyan)
                }
            }

            if (node.mac.isNotBlank()) {
                Text(
                    text = "MAC Address: ${node.mac}",
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily)
                )
            }

            // Telemetry row: Connected time + Range + Load/Service Profile
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                if (node.firstSeenMillis > 0L) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Timer, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = "Seen: $durationText",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Sensors, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = when {
                            node.isThisDevice -> "0.0 m (Local)"
                            distMeters > 0.0 -> String.format(Locale.US, "~%.1f m (%.0f ft)", distMeters, distFeet)
                            node.rttMs > 0L -> "${node.rttMs} ms RTT"
                            else -> "Passive Host"
                        },
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily)
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Speed, contentDescription = null, tint = loadColor, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    val profileText = when {
                        node.isHub -> "Gateway Hub"
                        node.isThisDevice -> "Rate: ${node.connectionEatLevel} (${node.connectionEatScore}%)"
                        node.connectionEatScore > 0 -> "Services: ${node.connectionEatLevel} (${node.connectionEatScore}/100)"
                        else -> "Profile: ${node.connectionEatLevel}"
                    }
                    Text(
                        text = profileText,
                        style = MaterialTheme.typography.labelSmall,
                        color = loadColor,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }

            if (node.potentialThreats.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(RiskHighOrange.copy(alpha = 0.12f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Default.Warning, contentDescription = null, tint = RiskHighOrange, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = node.potentialThreats.first(),
                        style = MaterialTheme.typography.labelSmall,
                        color = RiskHighOrange
                    )
                }
            }

            if (node.openPorts.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    node.openPorts.take(12).forEach { port ->
                        AssistChip(
                            onClick = {},
                            label = {
                                Text(
                                    text = ":$port",
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily
                                    )
                                )
                            }
                        )
                    }
                }
            } else {
                Text(
                    text = "No open TCP ports recorded yet. Tap Deep Scan to probe this host.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (node.ip.isNotBlank() && node.ip != "Scanner") {
                OutlinedButton(
                    onClick = onDeepScan,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("topology_deep_scan_node")
                ) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(16.dp), tint = ElectricCyan)
                    Spacer(Modifier.width(6.dp))
                    Text("Deep Scan ${node.ip} Ports & CVEs")
                }
            }
        }
    }
}

@Composable
private fun TagBadge(text: String, color: Color) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelSmall,
        color = color,
        modifier = Modifier
            .background(color.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp)
    )
}

@Composable
private fun LegendDot(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(9.dp)
                .background(color, CircleShape)
        )
        Spacer(Modifier.width(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun DrawScope.drawDeviceGlyph(
    glyph: TopologyGlyph,
    center: Offset,
    radius: Float,
    color: Color
) {
    val stroke = 2.dp.toPx()
    when (glyph) {
        TopologyGlyph.ROUTER -> {
            // Router base bar + 2 Wi-Fi arcs
            drawRoundRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.85f, center.y + radius * 0.25f),
                size = Size(radius * 1.7f, radius * 0.45f),
                cornerRadius = CornerRadius(3f, 3f),
                style = Stroke(width = stroke)
            )
            drawArc(
                color = color,
                startAngle = 215f,
                sweepAngle = 110f,
                useCenter = false,
                topLeft = Offset(center.x - radius * 0.8f, center.y - radius * 0.9f),
                size = Size(radius * 1.6f, radius * 1.4f),
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            drawArc(
                color = color,
                startAngle = 225f,
                sweepAngle = 90f,
                useCenter = false,
                topLeft = Offset(center.x - radius * 0.48f, center.y - radius * 0.48f),
                size = Size(radius * 0.96f, radius * 0.9f),
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
        }
        TopologyGlyph.PHONE -> {
            drawRoundRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.5f, center.y - radius * 0.85f),
                size = Size(radius, radius * 1.7f),
                cornerRadius = CornerRadius(4f, 4f),
                style = Stroke(width = stroke)
            )
            drawCircle(
                color = color,
                radius = radius * 0.14f,
                center = Offset(center.x, center.y + radius * 0.55f)
            )
        }
        TopologyGlyph.PC -> {
            drawRoundRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.82f, center.y - radius * 0.65f),
                size = Size(radius * 1.64f, radius * 1.05f),
                cornerRadius = CornerRadius(3f, 3f),
                style = Stroke(width = stroke)
            )
            drawLine(
                color = color,
                start = Offset(center.x - radius * 0.55f, center.y + radius * 0.72f),
                end = Offset(center.x + radius * 0.55f, center.y + radius * 0.72f),
                strokeWidth = stroke
            )
        }
        TopologyGlyph.TV_MEDIA -> {
            drawRoundRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.9f, center.y - radius * 0.6f),
                size = Size(radius * 1.8f, radius * 1.15f),
                cornerRadius = CornerRadius(3f, 3f),
                style = Stroke(width = stroke)
            )
            drawCircle(
                color = color,
                radius = radius * 0.22f,
                center = center
            )
        }
        TopologyGlyph.PRINTER -> {
            drawRoundRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.8f, center.y - radius * 0.25f),
                size = Size(radius * 1.6f, radius * 0.8f),
                cornerRadius = CornerRadius(3f, 3f),
                style = Stroke(width = stroke)
            )
            drawRect(
                color = color,
                topLeft = Offset(center.x - radius * 0.45f, center.y - radius * 0.75f),
                size = Size(radius * 0.9f, radius * 0.5f),
                style = Stroke(width = stroke)
            )
        }
        TopologyGlyph.IOT, TopologyGlyph.GENERIC -> {
            drawCircle(
                color = color,
                radius = radius * 0.42f,
                center = center,
                style = Stroke(width = stroke)
            )
            drawCircle(
                color = color,
                radius = radius * 0.16f,
                center = center
            )
        }
    }
}

private fun inferGlyph(type: String, label: String, os: String): TopologyGlyph {
    val hay = "$type $label $os".lowercase(Locale.US)
    return when {
        "router" in hay || "gateway" in hay || "mesh" in hay -> TopologyGlyph.ROUTER
        "iphone" in hay || "ipad" in hay || "phone" in hay || "android" in hay || "pixel" in hay || "galaxy" in hay -> TopologyGlyph.PHONE
        "printer" in hay || "epson" in hay || "canon" in hay || "brother" in hay -> TopologyGlyph.PRINTER
        "tv" in hay || "media" in hay || "cast" in hay || "roku" in hay || "apple tv" in hay -> TopologyGlyph.TV_MEDIA
        "mac" in hay || "pc" in hay || "windows" in hay || "linux" in hay || "server" in hay || "nas" in hay -> TopologyGlyph.PC
        "iot" in hay || "camera" in hay || "smart" in hay || "hue" in hay -> TopologyGlyph.IOT
        else -> TopologyGlyph.GENERIC
    }
}

private fun buildTopologyNodes(
    report: ScanReport?,
    scanningState: ScanExecutionState.Scanning?,
    cachedHosts: List<DiscoveredHost> = emptyList()
): List<TopologyNode> {
    val activeLiveHosts = scanningState?.discoveredHosts?.takeIf { it.isNotEmpty() } ?: cachedHosts
    if (report == null && scanningState == null && activeLiveHosts.isEmpty()) {
        return emptyList()
    }

    val result = mutableListOf<TopologyNode>()
    val gatewayIp = report?.wifiFingerprint?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }
    val hubIp = gatewayIp ?: (report?.wifiFingerprint?.localIp?.takeIf { it.isNotBlank() } ?: "Gateway")

    result += TopologyNode(
        id = "hub_$hubIp",
        label = if (gatewayIp != null) {
            "Router (${report.wifiFingerprint?.ssid?.ifBlank { "LAN" }})"
        } else if (scanningState != null) {
            "Scanning LAN..."
        } else {
            "NetGuard Gateway"
        },
        ip = hubIp,
        mac = report?.wifiFingerprint?.bssid.orEmpty(),
        role = if (gatewayIp != null) "Gateway Router" else "Scanner Hub",
        vendor = report?.routerAudit?.vendorGuess ?: "Gateway",
        modelGuess = report?.routerAudit?.pageTitle?.takeIf { it.isNotBlank() }.orEmpty(),
        osGuess = report?.routerAudit?.vendorGuess ?: "Network Gateway",
        openPorts = emptyList(),
        riskScore = 0,
        isHub = true,
        estimatedDistanceMeters = report?.wifiFingerprint?.estimatedDistanceMeters ?: 0.0,
        glyph = TopologyGlyph.ROUTER
    )

    val byIp = linkedMapOf<String, TopologyNode>()

    report?.discoveredHosts?.forEach { host ->
        if (host.ip == hubIp && gatewayIp != null) {
            val existingHub = result[0]
            result[0] = existingHub.copy(
                openPorts = (existingHub.openPorts + host.openPorts).distinct().sorted(),
                osGuess = host.osGuess.takeIf { it != "Unknown" } ?: existingHub.osGuess,
                riskScore = maxOf(existingHub.riskScore, host.riskScore)
            )
        } else {
            val name = host.hostname.ifBlank { host.ip }
            byIp[host.ip] = TopologyNode(
                id = "host_${host.ip}",
                label = name,
                ip = host.ip,
                mac = host.mac,
                role = "Host (${host.reachableVia})",
                vendor = "",
                modelGuess = "",
                osGuess = host.osGuess,
                openPorts = host.openPorts,
                riskScore = host.riskScore.coerceAtLeast(
                    if (host.ip == report.resolvedTargetIp) report.threatScore else host.riskScore
                ),
                rttMs = host.rttMs,
                glyph = inferGlyph("", name, host.osGuess)
            )
        }
    }

    activeLiveHosts.forEach { host ->
        if (host.ip != hubIp && host.ip !in byIp) {
            val name = host.hostname.ifBlank { host.ip }
            byIp[host.ip] = TopologyNode(
                id = "live_${host.ip}",
                label = name,
                ip = host.ip,
                mac = host.mac,
                role = "Live (${host.reachableVia})",
                vendor = "",
                modelGuess = "",
                osGuess = host.osGuess,
                openPorts = host.openPorts,
                riskScore = host.riskScore,
                rttMs = host.rttMs,
                glyph = inferGlyph("", name, host.osGuess)
            )
        }
    }

    val targetIp = report?.resolvedTargetIp?.ifBlank { report.target }.orEmpty()
    if (report != null && targetIp.isNotBlank() && targetIp != hubIp) {
        val targetPortNums = report.openPorts.map { it.port }.distinct().sorted()
        val existing = byIp[targetIp]
        if (existing != null) {
            byIp[targetIp] = existing.copy(
                openPorts = (existing.openPorts + targetPortNums).distinct().sorted(),
                osGuess = report.osGuess.takeIf { it != "Unknown" } ?: existing.osGuess,
                riskScore = maxOf(existing.riskScore, report.threatScore)
            )
        } else {
            byIp[targetIp] = TopologyNode(
                id = "target_$targetIp",
                label = report.target,
                ip = targetIp,
                mac = "",
                role = "Primary Scan Target",
                vendor = "",
                modelGuess = "",
                osGuess = report.osGuess,
                openPorts = targetPortNums,
                riskScore = report.threatScore,
                glyph = inferGlyph("", report.target, report.osGuess)
            )
        }
    }

    report?.upnpDevices?.forEach { upnp ->
        if (upnp.ip.isNotBlank() && upnp.ip != hubIp) {
            val existing = byIp[upnp.ip]
            if (existing != null) {
                byIp[upnp.ip] = existing.copy(
                    label = upnp.friendlyName.ifBlank { existing.label },
                    vendor = upnp.manufacturer.ifBlank { existing.vendor },
                    modelGuess = upnp.modelName.ifBlank { existing.modelGuess },
                    openPorts = (existing.openPorts + upnp.advertisedPorts).distinct().sorted(),
                    glyph = inferGlyph("UPnP", upnp.friendlyName, upnp.serverHeader)
                )
            } else {
                val label = upnp.friendlyName.ifBlank { upnp.modelName.ifBlank { "UPnP Device" } }
                byIp[upnp.ip] = TopologyNode(
                    id = "upnp_${upnp.ip}",
                    label = label,
                    ip = upnp.ip,
                    mac = "",
                    role = "UPnP / IoT (${upnp.manufacturer})",
                    vendor = upnp.manufacturer,
                    modelGuess = upnp.modelName,
                    osGuess = upnp.serverHeader.ifBlank { "Embedded UPnP" },
                    openPorts = upnp.advertisedPorts.ifEmpty { listOf(1900) },
                    riskScore = 40,
                    glyph = inferGlyph("IoT", label, upnp.serverHeader)
                )
            }
        }
    }

    report?.mdnsServices?.forEach { mdns ->
        if (mdns.hostIp.isNotBlank() && mdns.hostIp != hubIp) {
            val existing = byIp[mdns.hostIp]
            if (existing != null) {
                byIp[mdns.hostIp] = existing.copy(
                    openPorts = (existing.openPorts + listOfNotNull(mdns.port.takeIf { it > 0 })).distinct().sorted()
                )
            } else {
                val label = mdns.serviceName.ifBlank { mdns.serviceType }
                byIp[mdns.hostIp] = TopologyNode(
                    id = "mdns_${mdns.hostIp}_${mdns.port}",
                    label = label,
                    ip = mdns.hostIp,
                    mac = "",
                    role = "mDNS (${mdns.serviceType})",
                    vendor = "",
                    modelGuess = "",
                    osGuess = "Bonjour / mDNS Node",
                    openPorts = listOfNotNull(mdns.port.takeIf { it > 0 }),
                    riskScore = 20,
                    glyph = inferGlyph("Media", label, mdns.serviceType)
                )
            }
        }
    }

    report?.connectedDevices?.forEach { dev ->
        if (dev.ip.isNotBlank() && dev.ip != hubIp) {
            val portNums = dev.openPorts.map { it.port }.distinct().sorted()
            val existing = byIp[dev.ip]
            byIp[dev.ip] = TopologyNode(
                id = "dev_${dev.ip}",
                label = dev.deviceName.ifBlank { existing?.label ?: dev.ip },
                ip = dev.ip,
                mac = dev.mac.ifBlank { existing?.mac.orEmpty() },
                role = dev.deviceType.ifBlank { existing?.role ?: "LAN Device" },
                vendor = dev.vendor,
                modelGuess = dev.modelGuess,
                osGuess = dev.osGuess.takeIf { it != "Unknown" } ?: existing?.osGuess ?: "Unknown",
                openPorts = ((existing?.openPorts.orEmpty()) + portNums).distinct().sorted(),
                riskScore = maxOf(existing?.riskScore ?: 0, dev.riskScore),
                isThisDevice = dev.isThisDevice,
                isRandomizedMac = dev.isRandomizedMac,
                estimatedDistanceMeters = dev.estimatedDistanceMeters,
                connectionEatScore = dev.connectionEatScore,
                connectionEatLevel = dev.connectionEatLevel,
                firstSeenMillis = dev.firstSeenMillis,
                rttMs = dev.rttMs,
                potentialThreats = dev.potentialThreats,
                activityNote = dev.estimatedActivityNote,
                glyph = inferGlyph(dev.deviceType, dev.deviceName, dev.osGuess)
            )
        }
    }

    result.addAll(byIp.values)
    return result
}
