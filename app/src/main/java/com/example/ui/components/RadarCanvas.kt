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
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.model.DiscoveredHost
import com.example.model.PortResult
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun RadarCanvas(
    isScanning: Boolean,
    discoveredPorts: List<PortResult>,
    progress: Float,
    modifier: Modifier = Modifier,
    discoveredHostCount: Int = 0,
    discoveredHosts: List<DiscoveredHost> = emptyList()
) {
    val infiniteTransition = rememberInfiniteTransition(label = "radar_sweep")
    val sweepAngle by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2100, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweep_angle"
    )
    val pulseRadius by infiniteTransition.animateFloat(
        initialValue = 0.14f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1900, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse_ring_1"
    )
    val pulseRadius2 by infiniteTransition.animateFloat(
        initialValue = 0.14f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1900, delayMillis = 950, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse_ring_2"
    )
    val blipPulse by infiniteTransition.animateFloat(
        initialValue = 0.72f,
        targetValue = 1.38f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "blip_pulse"
    )

    val animatedProgress by animateFloatAsState(
        targetValue = progress.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 350, easing = FastOutSlowInEasing),
        label = "radar_progress"
    )

    val ringColor = MaterialTheme.colorScheme.outline
    val accentColor = ElectricCyan

    Box(
        modifier = modifier.size(242.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val maxR = minOf(size.width, size.height) / 2f - 14f

            // Ambient radar glow
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        accentColor.copy(alpha = if (isScanning) 0.18f else 0.07f),
                        accentColor.copy(alpha = if (isScanning) 0.05f else 0.01f),
                        Color.Transparent
                    ),
                    center = center,
                    radius = maxR
                ),
                radius = maxR,
                center = center
            )

            // Outer compass tick marks every 10 degrees
            for (deg in 0 until 360 step 10) {
                val rad = Math.toRadians(deg.toDouble())
                val isCardinal = deg % 90 == 0
                val isMajor = deg % 30 == 0
                val inner = maxR - when {
                    isCardinal -> 12f
                    isMajor -> 7f
                    else -> 3.5f
                }
                val start = Offset(
                    center.x + (inner * cos(rad)).toFloat(),
                    center.y + (inner * sin(rad)).toFloat()
                )
                val end = Offset(
                    center.x + (maxR * cos(rad)).toFloat(),
                    center.y + (maxR * sin(rad)).toFloat()
                )
                drawLine(
                    color = ringColor.copy(alpha = if (isCardinal) 0.75f else if (isMajor) 0.45f else 0.22f),
                    start = start,
                    end = end,
                    strokeWidth = if (isCardinal) 2.2f else 1f
                )
            }

            // Concentric range circles
            listOf(0.28f, 0.54f, 0.78f, 1.0f).forEachIndexed { idx, factor ->
                drawCircle(
                    color = ringColor.copy(alpha = if (idx == 3) 0.55f else 0.34f),
                    radius = maxR * factor,
                    center = center,
                    style = Stroke(
                        width = if (idx == 3) 1.6f else 1.2f,
                        pathEffect = if (idx == 1) PathEffect.dashPathEffect(floatArrayOf(6f, 6f)) else null
                    )
                )
            }

            // Crosshairs
            drawLine(
                color = ringColor.copy(alpha = 0.28f),
                start = Offset(center.x - maxR, center.y),
                end = Offset(center.x + maxR, center.y),
                strokeWidth = 1f
            )
            drawLine(
                color = ringColor.copy(alpha = 0.28f),
                start = Offset(center.x, center.y - maxR),
                end = Offset(center.x, center.y + maxR),
                strokeWidth = 1f
            )

            if (isScanning) {
                // Dual staggered sonar ripples
                drawCircle(
                    color = accentColor.copy(alpha = (1f - pulseRadius) * 0.52f),
                    radius = maxR * pulseRadius,
                    center = center,
                    style = Stroke(width = 3f)
                )
                drawCircle(
                    color = accentColor.copy(alpha = (1f - pulseRadius2) * 0.34f),
                    radius = maxR * pulseRadius2,
                    center = center,
                    style = Stroke(width = 2f)
                )

                // Outer progress arc
                drawArc(
                    color = accentColor.copy(alpha = 0.88f),
                    startAngle = -90f,
                    sweepAngle = animatedProgress * 360f,
                    useCenter = false,
                    topLeft = Offset(center.x - maxR - 5f, center.y - maxR - 5f),
                    size = Size((maxR + 5f) * 2f, (maxR + 5f) * 2f),
                    style = Stroke(width = 4.2f, cap = StrokeCap.Round)
                )

                // Fading sweep trail
                val sweepGrad = Brush.sweepGradient(
                    0.0f to Color.Transparent,
                    0.68f to Color.Transparent,
                    0.94f to accentColor.copy(alpha = 0.36f),
                    1.0f to accentColor.copy(alpha = 0.82f),
                    center = center
                )
                drawArc(
                    brush = sweepGrad,
                    startAngle = sweepAngle - 94f,
                    sweepAngle = 96f,
                    useCenter = true,
                    topLeft = Offset(center.x - maxR, center.y - maxR),
                    size = Size(maxR * 2f, maxR * 2f)
                )

                // Leading sweep beam
                val rad = Math.toRadians(sweepAngle.toDouble())
                val endX = center.x + (maxR * cos(rad)).toFloat()
                val endY = center.y + (maxR * sin(rad)).toFloat()
                drawLine(
                    color = accentColor,
                    start = center,
                    end = Offset(endX, endY),
                    strokeWidth = 3f
                )
            } else {
                // Gentle idle heartbeat ring
                drawCircle(
                    color = accentColor.copy(alpha = (1f - pulseRadius) * 0.24f),
                    radius = maxR * (0.28f + pulseRadius * 0.48f),
                    center = center,
                    style = Stroke(width = 1.6f)
                )
            }

            // Plot discovered LAN hosts as connected radar blips with link vectors
            discoveredHosts.take(24).forEachIndexed { idx, host ->
                val lastOctet = host.ip.substringAfterLast('.').toIntOrNull() ?: (idx * 23 + 17)
                val angleDeg = ((lastOctet * 29 + idx * 47) % 360).toDouble()
                val distFactor = 0.34f + ((idx % 4) * 0.145f)
                val hx = center.x + (maxR * distFactor * cos(Math.toRadians(angleDeg))).toFloat()
                val hy = center.y + (maxR * distFactor * sin(Math.toRadians(angleDeg))).toFloat()
                val hostColor = when {
                    host.riskScore >= 81 -> RiskCriticalRed
                    host.riskScore >= 61 -> RiskHighOrange
                    host.riskScore >= 31 -> RiskMediumYellow
                    else -> accentColor
                }
                drawLine(
                    color = hostColor.copy(alpha = 0.20f),
                    start = center,
                    end = Offset(hx, hy),
                    strokeWidth = 1f
                )
                drawCircle(
                    color = hostColor.copy(alpha = 0.24f),
                    radius = 11f * blipPulse,
                    center = Offset(hx, hy)
                )
                drawCircle(
                    color = hostColor,
                    radius = 5.5f,
                    center = Offset(hx, hy)
                )
            }

            // Plot discovered open ports as pulsing blips
            discoveredPorts.take(26).forEachIndexed { idx, port ->
                val angle = ((port.port * 37 + idx * 53 + 19) % 360).toDouble()
                val distFactor = 0.24f + ((idx % 5) * 0.15f)
                val bx = center.x + (maxR * distFactor * cos(Math.toRadians(angle))).toFloat()
                val by = center.y + (maxR * distFactor * sin(Math.toRadians(angle))).toFloat()
                val blipColor = if (port.port in listOf(23, 445, 3389, 6379)) RiskCriticalRed else RiskLowGreen
                drawCircle(
                    color = blipColor.copy(alpha = 0.26f),
                    radius = 9f * blipPulse,
                    center = Offset(bx, by)
                )
                drawCircle(
                    color = blipColor,
                    radius = 4.2f,
                    center = Offset(bx, by)
                )
            }

            // Center emitter halo + core
            drawCircle(
                color = accentColor.copy(alpha = 0.28f),
                radius = 13f * if (isScanning) blipPulse else 1f,
                center = center
            )
            drawCircle(
                color = accentColor,
                radius = 6.5f,
                center = center
            )
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(top = 140.dp)
        ) {
            val effectiveHosts = maxOf(discoveredHostCount, discoveredHosts.size)
            if (isScanning) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    modifier = Modifier
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.9f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 10.dp, vertical = 3.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .background(RiskLowGreen, CircleShape)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = "${(animatedProgress * 100).toInt()}%" +
                            if (effectiveHosts > 0) " • $effectiveHosts devs" else "",
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = accentColor,
                        fontWeight = FontWeight.Bold
                    )
                }
            } else if (effectiveHosts > 0 || discoveredPorts.isNotEmpty()) {
                Text(
                    text = "$effectiveHosts LAN nodes • ${discoveredPorts.size} ports",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = accentColor,
                    modifier = Modifier
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.88f), RoundedCornerShape(16.dp))
                        .padding(horizontal = 10.dp, vertical = 2.dp)
                )
            }
        }
    }
}
