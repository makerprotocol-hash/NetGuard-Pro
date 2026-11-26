package com.example.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color

// NetGuard Pro Obsidian & Electric Cyan Palette
val ObsidianBg = Color(0xFF0D1117)
val ObsidianCard = Color(0xFF161B22)
val ObsidianElevated = Color(0xFF21262D)
val ObsidianBorder = Color(0xFF30363D)

val ElectricCyan = Color(0xFF58A6FF)
val ElectricCyanContainer = Color(0xFF132F4C)
val OnElectricCyan = Color(0xFF03192E)

val TextPrimaryDark = Color(0xFFE6EDF3)
val TextSecondaryDark = Color(0xFF8B949E)

// Semantic Threat Colors
val RiskLowGreen = Color(0xFF2EA043)
val RiskMediumYellow = Color(0xFFD29922)
val RiskHighOrange = Color(0xFFDB6D28)
val RiskCriticalRed = Color(0xFFF85149)

val NetGuardDarkColorScheme = darkColorScheme(
    primary = ElectricCyan,
    onPrimary = OnElectricCyan,
    primaryContainer = ElectricCyanContainer,
    onPrimaryContainer = Color(0xFFD2E4FF),
    secondary = Color(0xFF79C0FF),
    onSecondary = Color(0xFF07233D),
    secondaryContainer = Color(0xFF1B2B3D),
    onSecondaryContainer = Color(0xFFCFE6FF),
    tertiary = Color(0xFF3FB950),
    onTertiary = Color(0xFF06250D),
    background = ObsidianBg,
    onBackground = TextPrimaryDark,
    surface = ObsidianCard,
    onSurface = TextPrimaryDark,
    surfaceVariant = ObsidianElevated,
    onSurfaceVariant = TextSecondaryDark,
    outline = ObsidianBorder,
    outlineVariant = Color(0xFF262C36),
    error = RiskCriticalRed,
    onError = Color(0xFF3D0605)
)

val NetGuardLightColorScheme = lightColorScheme(
    primary = Color(0xFF0969DA),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDDF4FF),
    onPrimaryContainer = Color(0xFF052C65),
    secondary = Color(0xFF218BFF),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFEAF5FF),
    onSecondaryContainer = Color(0xFF0A3069),
    tertiary = Color(0xFF1A7F37),
    onTertiary = Color.White,
    background = Color(0xFFF6F8FA),
    onBackground = Color(0xFF1F2328),
    surface = Color.White,
    onSurface = Color(0xFF1F2328),
    surfaceVariant = Color(0xFFEFF2F5),
    onSurfaceVariant = Color(0xFF57606A),
    outline = Color(0xFFD0D7DE),
    outlineVariant = Color(0xFFE1E6EB),
    error = Color(0xFFCF222E),
    onError = Color.White
)
