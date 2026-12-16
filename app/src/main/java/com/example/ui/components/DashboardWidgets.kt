package com.example.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.RiskLevel
import com.example.model.ScanReport
import com.example.model.ScheduledWorkStatusUi
import com.example.scanner.ThreatScoreCalculator
import com.example.ui.ScanExecutionState
import com.example.ui.ScanHistoryItem
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ExecutiveSecurityHeroCard(
    lastReport: ScanReport?,
    scanState: ScanExecutionState,
    workStatus: ScheduledWorkStatusUi,
    useRootMode: Boolean,
    onViewResults: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isScanning = scanState is ScanExecutionState.Scanning
    val score = lastReport?.threatScore
    val grade = score?.let { ThreatScoreCalculator.securityGradeForScore(it) } ?: "--"
    val healthFraction = if (score != null) ((100 - score).coerceIn(0, 100) / 100f) else 0.85f
    val gaugeColor = when {
        score == null -> ElectricCyan
        else -> riskColorForScore(score)
    }

    val animatedGauge by animateFloatAsState(
        targetValue = healthFraction,
        animationSpec = tween(durationMillis = 650, easing = FastOutSlowInEasing),
        label = "hero_posture_gauge"
    )

    val ssid = lastReport?.wifiFingerprint?.ssid?.takeIf { it.isNotBlank() && it != "<unknown ssid>" }
    val gateway = lastReport?.wifiFingerprint?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" }
        ?: lastReport?.routerAudit?.gatewayIp?.takeIf { it.isNotBlank() }

    val bannerAnim = rememberInfiniteTransition(label = "hero_banner_anim")
    val beamProgress by bannerAnim.animateFloat(
        initialValue = -0.25f,
        targetValue = 1.25f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 4200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "beam_progress"
    )
    val crestOrbit by bannerAnim.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 6000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "crest_orbit"
    )
    val livePulse by bannerAnim.animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1000),
            repeatMode = RepeatMode.Reverse
        ),
        label = "hero_live_pulse"
    )

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(22.dp),
        modifier = modifier
            .fillMaxWidth()
            .border(
                width = 1.4.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        ElectricCyan.copy(alpha = 0.78f),
                        RiskLowGreen.copy(alpha = 0.55f),
                        ElectricCyan.copy(alpha = 0.45f)
                    )
                ),
                shape = RoundedCornerShape(22.dp)
            )
            .testTag("executive_hero_card")
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            // Hero Banner Backdrop Artwork
            Image(
                painter = painterResource(id = R.drawable.img_hero_banner_1797458826340),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                alpha = 0.34f,
                modifier = Modifier.matchParentSize()
            )
            // Scrim & Animated Telemetry Beam Overlay
            Canvas(modifier = Modifier.matchParentSize()) {
                drawRect(
                    brush = Brush.horizontalGradient(
                        colors = listOf(
                            Color(0xD9060B16),
                            Color(0xAD091426),
                            Color(0xD9060B16)
                        )
                    )
                )
                val beamX = size.width * beamProgress
                val beamWidth = size.width * 0.28f
                drawRect(
                    brush = Brush.horizontalGradient(
                        colors = listOf(
                            Color.Transparent,
                            ElectricCyan.copy(alpha = 0.14f),
                            RiskLowGreen.copy(alpha = 0.10f),
                            Color.Transparent
                        ),
                        startX = beamX - beamWidth / 2f,
                        endX = beamX + beamWidth / 2f
                    )
                )
                // Animated top telemetry conduit line + traveling packet node
                val lineY = 3.dp.toPx()
                drawLine(
                    color = ElectricCyan.copy(alpha = 0.28f),
                    start = Offset(0f, lineY),
                    end = Offset(size.width, lineY),
                    strokeWidth = 2.dp.toPx()
                )
                val dotX = (size.width * beamProgress).coerceIn(0f, size.width)
                drawCircle(
                    color = ElectricCyan.copy(alpha = 0.9f),
                    radius = 3.5.dp.toPx(),
                    center = Offset(dotX, lineY)
                )
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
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
                            contentAlignment = Alignment.Center,
                            modifier = Modifier.size(58.dp)
                        ) {
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                drawArc(
                                    brush = Brush.sweepGradient(
                                        listOf(
                                            Color.Transparent,
                                            ElectricCyan,
                                            RiskLowGreen,
                                            Color.Transparent
                                        )
                                    ),
                                    startAngle = crestOrbit,
                                    sweepAngle = 190f,
                                    useCenter = false,
                                    style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round)
                                )
                            }
                            Image(
                                painter = painterResource(id = R.drawable.img_netguard_logo_1797458826724),
                                contentDescription = "NetGuard Pro Shield",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .size(48.dp)
                                    .clip(CircleShape)
                                    .border(1.5.dp, ElectricCyan.copy(alpha = 0.7f), CircleShape)
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .background(
                                            color = (if (isScanning) ElectricCyan else RiskLowGreen).copy(alpha = livePulse),
                                            shape = CircleShape
                                        )
                                )
                                Text(
                                    text = "NETGUARD PRO • SOC",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = ElectricCyan,
                                    fontWeight = FontWeight.Bold
                                )
                                if (useRootMode) {
                                    Text(
                                        text = "ROOT",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = RiskLowGreen,
                                        modifier = Modifier
                                            .background(RiskLowGreen.copy(alpha = 0.16f), RoundedCornerShape(6.dp))
                                            .padding(horizontal = 5.dp, vertical = 1.dp)
                                    )
                                }
                            }
                            Text(
                                text = when {
                                    isScanning -> "Live Scan Active"
                                    lastReport != null -> "Target: ${lastReport.target}"
                                    else -> "Ready for First Audit"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = buildString {
                                    if (!ssid.isNullOrBlank()) append("Wi-Fi: $ssid")
                                    if (!gateway.isNullOrBlank()) {
                                        if (isNotEmpty()) append(" • ")
                                        append("GW $gateway")
                                    }
                                    if (isEmpty()) {
                                        append(
                                            if (workStatus.enabled) "Watchdog armed (${workStatus.intervalHours}h)"
                                            else "16-module scanner & AI analyst ready"
                                        )
                                    }
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = Color(0xFFB7C9E2),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    // Animated Security Grade Gauge
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(72.dp)
                            .clickable(enabled = lastReport != null) { onViewResults() }
                    ) {
                        val trackColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val strokeW = 7.dp.toPx()
                            val pad = strokeW / 2f
                            drawArc(
                                color = trackColor,
                                startAngle = -90f,
                                sweepAngle = 360f,
                                useCenter = false,
                                topLeft = Offset(pad, pad),
                                size = Size(size.width - strokeW, size.height - strokeW),
                                style = Stroke(width = strokeW, cap = StrokeCap.Round)
                            )
                            drawArc(
                                color = gaugeColor,
                                startAngle = -90f,
                                sweepAngle = animatedGauge * 360f,
                                useCenter = false,
                                topLeft = Offset(pad, pad),
                                size = Size(size.width - strokeW, size.height - strokeW),
                                style = Stroke(width = strokeW, cap = StrokeCap.Round)
                            )
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = grade,
                                style = MaterialTheme.typography.titleLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = gaugeColor,
                                fontWeight = FontWeight.ExtraBold
                            )
                            Text(
                                text = if (score != null) "$score/100" else "SCORE",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = Color(0xFFB7C9E2)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun DashboardKpiGrid(
    lastReport: ScanReport?,
    historyItems: List<ScanHistoryItem>,
    workStatus: ScheduledWorkStatusUi,
    onOpenRouter: () -> Unit,
    onViewResults: () -> Unit,
    onRunWatchdogNow: () -> Unit,
    onOpenWatchdogSettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val latestTwo = remember(historyItems) { historyItems.sortedByDescending { it.timestampMillis }.take(2) }
    val scoreDelta = if (latestTwo.size >= 2) latestTwo[0].threatScore - latestTwo[1].threatScore else null

    val pulse = rememberInfiniteTransition(label = "watchdog_dot")
    val dotAlpha by pulse.animateFloat(
        initialValue = 0.4f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "dot_alpha"
    )

    BoxWithConstraints(modifier = modifier.fillMaxWidth()) {
        val wide = maxWidth >= 600.dp

        val card1: @Composable (Modifier) -> Unit = { m ->
            val score = lastReport?.threatScore
            val riskText = lastReport?.riskLevel?.label ?: "UNSCANNED"
            val trendLabel = when {
                scoreDelta == null -> if (score == null) "Run scan to baseline" else "Baseline established"
                scoreDelta < 0 -> "${scoreDelta} risk pts (Improved)"
                scoreDelta > 0 -> "+${scoreDelta} risk pts (Elevated)"
                else -> "0 pts change vs prior"
            }
            val trendColor = when {
                scoreDelta == null -> MaterialTheme.colorScheme.onSurfaceVariant
                scoreDelta <= 0 -> RiskLowGreen
                else -> RiskHighOrange
            }
            KpiStatCard(
                title = "THREAT SCORE",
                value = if (score != null) "$score/100" else "--",
                subtitle = riskText,
                footnote = trendLabel,
                accentColor = if (score != null) riskColorForScore(score) else ElectricCyan,
                footnoteColor = trendColor,
                icon = Icons.Default.Shield,
                onClick = if (lastReport != null) onViewResults else null,
                modifier = m.testTag("kpi_threat_score_card")
            )
        }

        val card2: @Composable (Modifier) -> Unit = { m ->
            val devCount = lastReport?.connectedDevices?.size ?: 0
            val gw = lastReport?.wifiFingerprint?.gatewayIp?.takeIf { it.isNotBlank() && it != "0.0.0.0" } ?: "--"
            val flagged = lastReport?.connectedDevices?.count { it.potentialThreats.isNotEmpty() } ?: 0
            KpiStatCard(
                title = "LAN NODES",
                value = "$devCount",
                subtitle = if (flagged > 0) "$flagged flagged" else "Gateway $gw",
                footnote = "Tap to inspect devices",
                accentColor = if (flagged > 0) RiskHighOrange else ElectricCyan,
                footnoteColor = ElectricCyan,
                icon = Icons.Default.Devices,
                onClick = onOpenRouter,
                modifier = m.testTag("kpi_lan_nodes_card")
            )
        }

        val card3: @Composable (Modifier) -> Unit = { m ->
            val openCount = lastReport?.openPorts?.size ?: 0
            val cveCount = lastReport?.allCves?.size ?: 0
            val sslCount = lastReport?.sslFindings?.size ?: 0
            KpiStatCard(
                title = "EXPOSURE",
                value = "$openCount ports",
                subtitle = "$cveCount CVE(s)",
                footnote = "$sslCount TLS cert(s) audited",
                accentColor = when {
                    cveCount > 0 -> RiskHighOrange
                    openCount > 0 -> RiskMediumYellow
                    else -> RiskLowGreen
                },
                footnoteColor = MaterialTheme.colorScheme.onSurfaceVariant,
                icon = Icons.Default.BugReport,
                onClick = if (lastReport != null) onViewResults else null,
                modifier = m.testTag("kpi_exposure_card")
            )
        }

        val card4: @Composable (Modifier) -> Unit = { m ->
            WatchdogStatusCard(
                workStatus = workStatus,
                dotAlpha = dotAlpha,
                onRunNow = onRunWatchdogNow,
                onConfigure = onOpenWatchdogSettings,
                modifier = m
            )
        }

        if (wide) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                card1(Modifier.weight(1f))
                card2(Modifier.weight(1f))
                card3(Modifier.weight(1f))
                card4(Modifier.weight(1f))
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    card1(Modifier.weight(1f))
                    card2(Modifier.weight(1f))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    card3(Modifier.weight(1f))
                    card4(Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun KpiStatCard(
    title: String,
    value: String,
    subtitle: String,
    footnote: String,
    accentColor: Color,
    footnoteColor: Color,
    icon: ImageVector,
    onClick: (() -> Unit)?,
    modifier: Modifier = Modifier
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = modifier
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
            .let { if (onClick != null) it.clickable { onClick() } else it }
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(16.dp)
                )
            }
            Row(
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = value,
                    style = MaterialTheme.typography.titleLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = accentColor,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(bottom = 2.dp)
                )
            }
            Text(
                text = footnote,
                style = MaterialTheme.typography.labelSmall,
                color = footnoteColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun WatchdogStatusCard(
    workStatus: ScheduledWorkStatusUi,
    dotAlpha: Float,
    onRunNow: () -> Unit,
    onConfigure: () -> Unit,
    modifier: Modifier = Modifier
) {
    val statusColor = when {
        workStatus.isRunningNow -> ElectricCyan
        workStatus.enabled -> RiskLowGreen
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val telemetry = workStatus.telemetry
    val lastRunLine = if (telemetry.lastRunTimestampMillis > 0L) {
        val fmt = remember { SimpleDateFormat("MMM d HH:mm", Locale.getDefault()) }
        "Last: ${fmt.format(Date(telemetry.lastRunTimestampMillis))}"
    } else if (workStatus.enabled) {
        "Every ${workStatus.intervalHours}h auto"
    } else {
        "Enable in Settings"
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = modifier
            .border(
                width = 1.dp,
                color = if (workStatus.enabled || workStatus.isRunningNow) statusColor.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outline,
                shape = RoundedCornerShape(16.dp)
            )
            .testTag("dashboard_watchdog_card")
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
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .background(
                                statusColor.copy(alpha = if (workStatus.enabled || workStatus.isRunningNow) dotAlpha else 0.5f),
                                CircleShape
                            )
                    )
                    Text(
                        text = "WATCHDOG",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Icon(
                    imageVector = Icons.Default.Schedule,
                    contentDescription = null,
                    tint = statusColor,
                    modifier = Modifier.size(16.dp)
                )
            }

            Text(
                text = workStatus.workerStateLabel,
                style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                color = statusColor,
                fontWeight = FontWeight.Bold,
                maxLines = 1
            )

            Text(
                text = lastRunLine,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilledTonalButton(
                    onClick = onRunNow,
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(32.dp)
                        .testTag("dashboard_run_watchdog_button")
                ) {
                    Icon(Icons.Default.PlayCircle, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Run", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                }
                OutlinedButton(
                    onClick = onConfigure,
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    modifier = Modifier
                        .height(32.dp)
                        .testTag("dashboard_tune_watchdog_button")
                ) {
                    Icon(Icons.Default.Tune, contentDescription = "Configure Watchdog", modifier = Modifier.size(14.dp))
                }
            }
        }
    }
}

@Composable
fun RiskTrendSparklineCard(
    historyItems: List<ScanHistoryItem>,
    modifier: Modifier = Modifier
) {
    val points = remember(historyItems) {
        historyItems
            .sortedBy { it.timestampMillis }
            .takeLast(10)
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(18.dp),
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(18.dp))
            .testTag("risk_trend_sparkline_card")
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
                Column {
                    Text(
                        text = "RISK POSTURE TIMELINE",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = ElectricCyan,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (points.size >= 2) {
                            "Last ${points.size} audits • Avg ${points.map { it.threatScore }.average().toInt()}/100"
                        } else {
                            "Run multiple scans or scheduled audits to plot risk drift"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (points.isNotEmpty()) {
                    val peak = points.maxOf { it.threatScore }
                    Text(
                        text = "PEAK $peak",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = riskColorForScore(peak),
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier
                            .background(riskColorForScore(peak).copy(alpha = 0.14f), RoundedCornerShape(8.dp))
                            .padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

            if (points.size >= 2) {
                val outlineCol = MaterialTheme.colorScheme.outline
                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(82.dp)
                ) {
                    val w = size.width
                    val h = size.height
                    val padX = 12f
                    val padY = 10f
                    val chartW = (w - padX * 2f).coerceAtLeast(1f)
                    val chartH = (h - padY * 2f).coerceAtLeast(1f)

                    // Reference risk threshold lines (score = 30 & 60)
                    listOf(30f, 60f).forEach { threshold ->
                        val y = padY + chartH * (1f - threshold / 100f)
                        drawLine(
                            color = outlineCol.copy(alpha = 0.45f),
                            start = Offset(padX, y),
                            end = Offset(w - padX, y),
                            strokeWidth = 1.2f,
                            pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))
                        )
                    }

                    val coords = points.mapIndexed { idx, item ->
                        val x = padX + (idx.toFloat() / (points.size - 1).coerceAtLeast(1)) * chartW
                        val y = padY + chartH * (1f - (item.threatScore.coerceIn(0, 100) / 100f))
                        Offset(x, y) to item.threatScore
                    }

                    val linePath = Path().apply {
                        coords.forEachIndexed { idx, (pt, _) ->
                            if (idx == 0) moveTo(pt.x, pt.y) else lineTo(pt.x, pt.y)
                        }
                    }
                    val fillPath = Path().apply {
                        addPath(linePath)
                        lineTo(coords.last().first.x, h - padY)
                        lineTo(coords.first().first.x, h - padY)
                        close()
                    }

                    drawPath(
                        path = fillPath,
                        brush = Brush.verticalGradient(
                            colors = listOf(ElectricCyan.copy(alpha = 0.28f), Color.Transparent),
                            startY = padY,
                            endY = h - padY
                        )
                    )
                    drawPath(
                        path = linePath,
                        color = ElectricCyan,
                        style = Stroke(width = 3.2f, cap = StrokeCap.Round)
                    )
                    coords.forEach { (pt, sc) ->
                        val dotCol = when {
                            sc >= 81 -> RiskCriticalRed
                            sc >= 61 -> RiskHighOrange
                            sc >= 31 -> RiskMediumYellow
                            else -> RiskLowGreen
                        }
                        drawCircle(color = dotCol, radius = 6f, center = pt)
                    }
                }
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp)
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f), RoundedCornerShape(10.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (points.size == 1) {
                            "1 baseline scan recorded (${points.first().threatScore}/100) — next audit unlocks drift curve"
                        } else {
                            "Awaiting baseline telemetry"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
