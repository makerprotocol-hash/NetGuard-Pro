package com.example.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.unit.dp
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow

@Composable
fun AnimatedShieldStatusBadge(
    threatScore: Int,
    modifier: Modifier = Modifier
) {
    val isSafe = threatScore <= 30
    val color = when {
        threatScore <= 30 -> RiskLowGreen
        threatScore <= 60 -> RiskMediumYellow
        else -> RiskCriticalRed
    }
    val infinite = rememberInfiniteTransition(label = "shield_status")
    val pulse by infinite.animateFloat(
        initialValue = 0.94f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (isSafe) 1800 else 950, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "shield_pulse"
    )

    Box(
        modifier = modifier
            .size(56.dp)
            .scale(pulse)
            .background(color.copy(alpha = 0.16f), CircleShape),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = if (isSafe) Icons.Default.VerifiedUser else Icons.Default.GppBad,
            contentDescription = if (isSafe) "Low risk shield" else "Threat detected shield",
            tint = color,
            modifier = Modifier.size(30.dp)
        )
    }
}
