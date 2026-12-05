package com.example.ui.screens

import android.content.Intent
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.scanner.SpeedTestEngine
import com.example.scanner.SpeedTestPhase
import com.example.scanner.SpeedTestProgress
import com.example.scanner.SpeedTestResult
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.sin

@Composable
fun SpeedTestToolPanel(
    defaultPayloadMb: Int = 10
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedMb by remember(defaultPayloadMb) { mutableIntStateOf(defaultPayloadMb.coerceIn(5, 25)) }
    var progress by remember {
        mutableStateOf(
            SpeedTestProgress(
                phase = SpeedTestPhase.IDLE,
                statusText = "Ready to test latency, download & upload speed",
                progress = 0f,
                currentMbps = 0.0
            )
        )
    }
    var activeJob by remember { mutableStateOf<Job?>(null) }
    var history by remember { mutableStateOf(SpeedTestEngine.loadHistory(context)) }

    val isRunning = progress.phase == SpeedTestPhase.PING ||
        progress.phase == SpeedTestPhase.DOWNLOAD ||
        progress.phase == SpeedTestPhase.UPLOAD

    val displayedMbps = when (progress.phase) {
        SpeedTestPhase.DOWNLOAD, SpeedTestPhase.UPLOAD -> progress.currentMbps
        SpeedTestPhase.COMPLETED -> progress.finalResult?.downloadMbps ?: progress.downloadMbps
        else -> 0.0
    }

    val animatedGaugeFraction by animateFloatAsState(
        targetValue = (ln(displayedMbps + 1.0) / ln(501.0)).toFloat().coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 280),
        label = "speed_gauge_anim"
    )

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // Hero Speedometer Card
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
                    .padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Speed, contentDescription = null, tint = ElectricCyan)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Internet Speed Test",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = progress.finalResult?.serverLabel ?: "Cloudflare Edge",
                        style = MaterialTheme.typography.labelSmall,
                        color = ElectricCyan
                    )
                }

                // Speedometer Arc Gauge
                val gaugeAccent = when (progress.phase) {
                    SpeedTestPhase.UPLOAD -> RiskLowGreen
                    SpeedTestPhase.ERROR -> RiskCriticalRed
                    else -> ElectricCyan
                }
                val trackBg = MaterialTheme.colorScheme.surfaceVariant
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.size(210.dp, 145.dp)
                ) {
                    Canvas(modifier = Modifier.matchParentSize()) {
                        val strokeW = 16.dp.toPx()
                        val arcSize = Size(size.width - strokeW * 2, (size.height - strokeW) * 1.45f)
                        val topLeft = Offset(strokeW, strokeW / 2f)

                        drawArc(
                            color = trackBg,
                            startAngle = 150f,
                            sweepAngle = 240f,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = Stroke(width = strokeW, cap = StrokeCap.Round)
                        )
                        drawArc(
                            color = gaugeAccent,
                            startAngle = 150f,
                            sweepAngle = 240f * animatedGaugeFraction,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = Stroke(width = strokeW, cap = StrokeCap.Round)
                        )

                        // Needle dot
                        val angleRad = Math.toRadians((150f + 240f * animatedGaugeFraction).toDouble())
                        val cx = topLeft.x + arcSize.width / 2f
                        val cy = topLeft.y + arcSize.height / 2f
                        val r = arcSize.width / 2f
                        val dotX = (cx + r * cos(angleRad)).toFloat()
                        val dotY = (cy + r * sin(angleRad)).toFloat()
                        drawCircle(color = Color.White, radius = 6.dp.toPx(), center = Offset(dotX, dotY))
                    }

                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.padding(top = 26.dp)
                    ) {
                        Text(
                            text = String.format(Locale.US, "%.1f", displayedMbps),
                            style = MaterialTheme.typography.headlineLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                            fontWeight = FontWeight.Bold,
                            color = gaugeAccent
                        )
                        Text(
                            text = when (progress.phase) {
                                SpeedTestPhase.UPLOAD -> "Mbps UPLOAD"
                                SpeedTestPhase.DOWNLOAD -> "Mbps DOWNLOAD"
                                SpeedTestPhase.PING -> "PROBING RTT"
                                SpeedTestPhase.COMPLETED -> "Mbps PEAK DOWN"
                                else -> "Mbps"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                // Live Throughput Sparkline
                if (progress.liveCurve.size >= 2) {
                    val maxSample = (progress.liveCurve.maxOrNull() ?: 10.0).coerceAtLeast(5.0)
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(64.dp)
                            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                            .padding(8.dp)
                    ) {
                        val path = Path()
                        progress.liveCurve.forEachIndexed { idx, mbps ->
                            val x = (idx.toFloat() / (progress.liveCurve.size - 1).coerceAtLeast(1)) * size.width
                            val y = size.height - ((mbps / maxSample).toFloat().coerceIn(0f, 1f) * size.height * 0.9f) - 2f
                            if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
                        }
                        drawPath(path, color = gaugeAccent, style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round))
                    }
                }

                if (isRunning) {
                    LinearProgressIndicator(
                        progress = { progress.progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp),
                        color = gaugeAccent
                    )
                }

                Text(
                    text = progress.errorMessage ?: progress.statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (progress.phase == SpeedTestPhase.ERROR) RiskCriticalRed else ElectricCyan
                )

                // Payload Size Selector
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Payload:", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    listOf(5 to "Fast 5 MB", 10 to "Standard 10 MB", 25 to "Deep 25 MB").forEach { (mb, label) ->
                        FilterChip(
                            selected = selectedMb == mb,
                            onClick = { if (!isRunning) selectedMb = mb },
                            label = { Text(label) }
                        )
                    }
                }

                // 4 Telemetry Tiles (Ping, Jitter, Download, Upload)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val dlShow = progress.finalResult?.downloadMbps ?: progress.downloadMbps
                    val ulShow = progress.finalResult?.uploadMbps ?: progress.uploadMbps
                    SpeedMetricTile(
                        title = "Ping",
                        value = if (progress.pingMs > 0) "${progress.pingMs} ms" else "--",
                        accent = if (progress.pingMs in 1..45) RiskLowGreen else ElectricCyan,
                        modifier = Modifier.weight(1f)
                    )
                    SpeedMetricTile(
                        title = "Jitter",
                        value = if (progress.pingMs > 0) "${progress.jitterMs} ms" else "--",
                        accent = if (progress.jitterMs <= 15) RiskLowGreen else RiskMediumYellow,
                        modifier = Modifier.weight(1f)
                    )
                    SpeedMetricTile(
                        title = "Download",
                        value = if (dlShow > 0.0) String.format(Locale.US, "%.1f Mbps", dlShow) else "--",
                        accent = ElectricCyan,
                        modifier = Modifier.weight(1.2f)
                    )
                    SpeedMetricTile(
                        title = "Upload",
                        value = if (ulShow > 0.0) String.format(Locale.US, "%.1f Mbps", ulShow) else "--",
                        accent = RiskLowGreen,
                        modifier = Modifier.weight(1.2f)
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = {
                            if (isRunning) {
                                activeJob?.cancel()
                                progress = progress.copy(
                                    phase = SpeedTestPhase.IDLE,
                                    statusText = "Speed test stopped"
                                )
                            } else {
                                activeJob = scope.launch {
                                    SpeedTestEngine.runSpeedTest(context, payloadMb = selectedMb).collect { update ->
                                        progress = update
                                        if (update.phase == SpeedTestPhase.COMPLETED) {
                                            history = SpeedTestEngine.loadHistory(context)
                                        }
                                    }
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isRunning) RiskCriticalRed else ElectricCyan,
                            contentColor = if (isRunning) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(50.dp)
                            .testTag("speed_test_start_button")
                    ) {
                        Icon(if (isRunning) Icons.Default.Stop else Icons.Default.PlayArrow, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text(if (isRunning) "Stop Test" else "Run Speed Test", fontWeight = FontWeight.Bold)
                    }

                    progress.finalResult?.let { res ->
                        OutlinedButton(
                            onClick = {
                                val text = buildString {
                                    appendLine("NetGuard Pro Speed Test (${res.connectionType})")
                                    appendLine("Server: ${res.serverLabel}")
                                    appendLine("Download: ${String.format(Locale.US, "%.2f", res.downloadMbps)} Mbps")
                                    appendLine("Upload: ${String.format(Locale.US, "%.2f", res.uploadMbps)} Mbps")
                                    appendLine("Ping: ${res.pingMs} ms • Jitter: ${res.jitterMs} ms • Loss: ${res.packetLossPct}%")
                                }
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, text)
                                }
                                runCatching {
                                    context.startActivity(Intent.createChooser(sendIntent, "Share Speed Test"))
                                }
                            },
                            modifier = Modifier.height(50.dp)
                        ) {
                            Icon(Icons.Default.Share, contentDescription = "Share speed result")
                        }
                    }
                }
            }
        }

        // Connection Readiness Rating
        progress.finalResult?.let { res ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.NetworkCheck, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Link Quality & Workload Readiness", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    }
                    ReadinessRow("4K UHD Video Streaming", res.downloadMbps >= 25.0)
                    ReadinessRow("Low-Latency Online Gaming", res.pingMs <= 50 && res.jitterMs <= 20)
                    ReadinessRow("HD Video Conferencing", res.downloadMbps >= 5.0 && res.uploadMbps >= 3.0)
                    ReadinessRow("Cloud Backup & Large Uploads", res.uploadMbps >= 15.0)
                }
            }
        }

        // Recent Speed Test History
        if (history.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Recent Speed Runs (${history.size})", style = MaterialTheme.typography.titleSmall, color = ElectricCyan)
                        IconButton(onClick = {
                            SpeedTestEngine.clearHistory(context)
                            history = emptyList()
                        }) {
                            Icon(Icons.Default.DeleteOutline, contentDescription = "Clear speed history", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    val fmt = remember { SimpleDateFormat("MMM dd HH:mm", Locale.US) }
                    history.take(6).forEachIndexed { idx, item ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "${item.connectionType} • ${item.serverLabel}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = "${fmt.format(Date(item.timestampMillis))} • ${item.pingMs}ms ping",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.ArrowDownward, contentDescription = null, tint = ElectricCyan, modifier = Modifier.size(14.dp))
                                    Text(
                                        text = String.format(Locale.US, "%.1f", item.downloadMbps),
                                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = ElectricCyan
                                    )
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.ArrowUpward, contentDescription = null, tint = RiskLowGreen, modifier = Modifier.size(14.dp))
                                    Text(
                                        text = String.format(Locale.US, "%.1f", item.uploadMbps),
                                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = RiskLowGreen
                                    )
                                }
                            }
                        }
                        if (idx < minOf(history.size, 6) - 1) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SpeedMetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
            .padding(horizontal = 8.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(title, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            fontWeight = FontWeight.Bold,
            color = accent,
            maxLines = 1
        )
    }
}

@Composable
private fun ReadinessRow(label: String, passed: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Default.CheckCircle,
                contentDescription = null,
                tint = if (passed) RiskLowGreen else RiskHighOrange,
                modifier = Modifier.size(15.dp)
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = if (passed) "OPTIMAL" else "LIMITED",
                style = MaterialTheme.typography.labelSmall,
                color = if (passed) RiskLowGreen else RiskHighOrange,
                fontWeight = FontWeight.Bold
            )
        }
    }
}
