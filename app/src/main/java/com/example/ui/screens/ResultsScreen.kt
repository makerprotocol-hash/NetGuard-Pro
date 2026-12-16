package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.scanner.ThreatScoreCalculator
import com.example.ui.AiReportUiState
import com.example.ui.AppStrings
import com.example.ui.components.AnimatedShieldStatusBadge
import com.example.ui.components.MarkdownViewer
import com.example.ui.components.RiskLevelBadge
import com.example.ui.components.ThreatScoreGauge
import com.example.ui.components.riskColorForScore
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskLowGreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ResultsScreen(
    strings: AppStrings,
    report: ScanReport,
    aiState: AiReportUiState,
    onRegenerateAi: (String?) -> Unit,
    onBack: () -> Unit,
    onScanTarget: (String, ScanProfile) -> Unit = { _, _ -> },
    usingPersonalGeminiKey: Boolean = false,
    onConfigureAiKey: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    BackHandler { onBack() }

    val tabs = listOf(
        "Overview", "Router & Devices", "Ports", "SSL/TLS", "HTTP Headers",
        "DNS", "Local Network", "AI Analysis", "Export"
    )
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(modifier = Modifier.widthIn(max = 860.dp).fillMaxSize()) {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = report.target,
                            style = MaterialTheme.typography.titleLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${report.resolvedTargetIp} • ${report.profile.label}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("results_back_button")
                    ) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )

            ScrollableTabRow(
                selectedTabIndex = selectedTab,
                edgePadding = 12.dp
            ) {
                tabs.forEachIndexed { index, title ->
                    Tab(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        text = { Text(title, maxLines = 1) },
                        modifier = Modifier.testTag("results_tab_$index")
                    )
                }
            }

            when (selectedTab) {
                0 -> OverviewTab(report = report, aiState = aiState, onJumpToAi = { selectedTab = 7 })
                1 -> RouterDevicesScreen(
                    report = report,
                    showHeaderControls = false,
                    onScanTarget = onScanTarget
                )
                2 -> PortsTab(report = report)
                3 -> SslTlsTab(report = report)
                4 -> HttpHeadersTab(report = report)
                5 -> DnsTab(report = report)
                6 -> LocalNetworkTab(report = report)
                7 -> AiAnalysisTab(
                    strings = strings,
                    report = report,
                    aiState = aiState,
                    onRegenerate = onRegenerateAi,
                    usingPersonalGeminiKey = usingPersonalGeminiKey,
                    onConfigureAiKey = onConfigureAiKey
                )
                8 -> ExportTab(report = report)
            }
        }
    }
}

@Composable
private fun OverviewTab(
    report: ScanReport,
    aiState: AiReportUiState,
    onJumpToAi: () -> Unit
) {
    val context = LocalContext.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(18.dp))
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                ThreatScoreGauge(score = report.threatScore, riskLevel = report.riskLevel)
                Spacer(Modifier.width(18.dp))
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val grade = ThreatScoreCalculator.securityGradeForScore(report.threatScore)
                        val gradeColor = riskColorForScore(report.threatScore)
                        Box(
                            modifier = Modifier
                                .background(gradeColor.copy(alpha = 0.16f), RoundedCornerShape(8.dp))
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                                .testTag("security_grade_badge")
                        ) {
                            Text(
                                text = "Grade $grade",
                                style = MaterialTheme.typography.labelMedium,
                                color = gradeColor,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        RiskLevelBadge(riskLevel = report.riskLevel)
                        AnimatedShieldStatusBadge(threatScore = report.threatScore)
                    }
                    Text(
                        text = "${report.openPorts.size} Open Ports • ${report.allCves.size} CVEs",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "OS Guess: ${report.osGuess}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "Completed in ${report.durationMillis} ms",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        if (report.smbV1Exposed) {
            Card(
                colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.16f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, RiskCriticalRed, RoundedCornerShape(14.dp))
            ) {
                Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Warning, contentDescription = null, tint = RiskCriticalRed)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "CRITICAL: SMBv1 dialect responded on port 445 (WannaCry / EternalBlue exposure risk).",
                        style = MaterialTheme.typography.bodySmall,
                        color = RiskCriticalRed,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        // Threat Score Breakdown
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Threat Score Breakdown", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                if (report.threatBreakdown.isEmpty()) {
                    Text("No risk points detected in current scan scope.", style = MaterialTheme.typography.bodySmall)
                } else {
                    report.threatBreakdown.forEach { item ->
                        Text("• $item", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // Security Hardening & Compliance Checklist
        SecurityHardeningCard(report = report)

        // AI Executive Summary Preview
        val aiText = when (aiState) {
            is AiReportUiState.Streaming -> aiState.markdown
            is AiReportUiState.Success -> aiState.markdown
            else -> report.aiReport.orEmpty()
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                    Text("AI Executive Summary", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                    TextButton(onClick = onJumpToAi) {
                        Text("Full Report")
                    }
                }
                when {
                    aiText.isNotBlank() -> {
                        MarkdownViewer(
                            markdown = aiText.lines().take(12).joinToString("\n"),
                            isStreaming = aiState is AiReportUiState.Streaming
                        )
                    }
                    aiState is AiReportUiState.Loading -> {
                        Text("Generating NetGuard Pro AI executive assessment...", style = MaterialTheme.typography.bodySmall)
                    }
                    aiState is AiReportUiState.Error -> {
                        Text(aiState.message, style = MaterialTheme.typography.bodySmall, color = RiskCriticalRed)
                    }
                    else -> {
                        Text("Open AI Analysis tab to view or regenerate report.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // External Intel (Shodan / Censys) Public Exposure Card
        if (report.externalIntel.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Public, contentDescription = null, tint = ElectricCyan)
                        Spacer(Modifier.width(8.dp))
                        Text("Public Exposure (External Intelligence)", style = MaterialTheme.typography.titleMedium)
                    }
                    report.externalIntel.forEach { ext ->
                        Column {
                            Text(
                                text = "${ext.provider} • ${ext.ip}",
                                style = MaterialTheme.typography.labelLarge,
                                color = ElectricCyan
                            )
                            if (ext.error != null) {
                                Text(ext.error, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            } else {
                                Text("Org: ${ext.org}  •  Ports: ${ext.openPorts.joinToString()}", style = MaterialTheme.typography.bodySmall)
                                if (ext.vulns.isNotEmpty()) {
                                    Text("Public CVEs: ${ext.vulns.joinToString()}", style = MaterialTheme.typography.bodySmall, color = RiskCriticalRed)
                                }
                            }
                            TextButton(onClick = {
                                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(ext.reportUrl))) }
                            }) {
                                Text("Open ${ext.provider} Report")
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }
}

private enum class HardeningStatus {
    PASS, FAIL, NOT_TESTED
}

@Composable
private fun SecurityHardeningCard(report: ScanReport) {
    val openNums = report.openPorts.map { it.port }.toSet()
    val hasPortScan = report.ports.isNotEmpty()
    val routerAudit = report.routerAudit
    val dnsResult = report.dnsResult

    val checks = listOf(
        "SMBv1 Protocol Disabled" to when {
            !hasPortScan -> HardeningStatus.NOT_TESTED
            445 in openNums && report.smbV1Exposed -> HardeningStatus.FAIL
            else -> HardeningStatus.PASS
        },
        "No Cleartext Telnet / FTP (21, 23)" to when {
            !hasPortScan -> HardeningStatus.NOT_TESTED
            21 in openNums || 23 in openNums -> HardeningStatus.FAIL
            else -> HardeningStatus.PASS
        },
        "TLS 1.2 / 1.3 Enforced (No TLS 1.0/1.1)" to when {
            report.sslFindings.isEmpty() -> HardeningStatus.NOT_TESTED
            report.sslFindings.none { it.weakProtocols.isNotEmpty() } -> HardeningStatus.PASS
            else -> HardeningStatus.FAIL
        },
        "Strong Cipher Suites Only" to when {
            report.sslFindings.isEmpty() -> HardeningStatus.NOT_TESTED
            report.sslFindings.none { it.weakCiphers.isNotEmpty() } -> HardeningStatus.PASS
            else -> HardeningStatus.FAIL
        },
        "HTTPS HSTS Header Enforced" to when {
            report.httpHeadersAudits.isEmpty() -> HardeningStatus.NOT_TESTED
            report.httpHeadersAudits.any { audit ->
                audit.checks.any { it.headerName == "Strict-Transport-Security" && it.status == com.example.model.HeaderStatus.PASS }
            } -> HardeningStatus.PASS
            else -> HardeningStatus.FAIL
        },
        "Router Gateway Admin Portal Isolated" to when {
            routerAudit == null -> HardeningStatus.NOT_TESTED
            routerAudit.wanAdminExposed || routerAudit.adminReachable -> HardeningStatus.FAIL
            else -> HardeningStatus.PASS
        },
        "DNSSEC / DoH Cross-Verified" to when {
            dnsResult == null -> HardeningStatus.NOT_TESTED
            dnsResult.dohCrossVerified || dnsResult.dnssecValidated -> HardeningStatus.PASS
            else -> HardeningStatus.FAIL
        }
    )
    val passed = checks.count { it.second == HardeningStatus.PASS }
    val tested = checks.count { it.second != HardeningStatus.NOT_TESTED }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                Text("Hardening Compliance Checklist", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                Text(
                    text = if (tested > 0) "$passed/$tested Tested Passed" else "0 Tested",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (tested > 0 && passed == tested) RiskLowGreen else ElectricCyan,
                    fontWeight = FontWeight.Bold
                )
            }
            checks.forEach { (label, status) ->
                val icon = when (status) {
                    HardeningStatus.PASS -> Icons.Default.CheckCircle
                    HardeningStatus.FAIL -> Icons.Default.Cancel
                    HardeningStatus.NOT_TESTED -> Icons.Default.HelpOutline
                }
                val tint = when (status) {
                    HardeningStatus.PASS -> RiskLowGreen
                    HardeningStatus.FAIL -> RiskCriticalRed
                    HardeningStatus.NOT_TESTED -> MaterialTheme.colorScheme.onSurfaceVariant
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = icon,
                            contentDescription = null,
                            tint = tint,
                            modifier = Modifier.padding(end = 8.dp)
                        )
                        Text(
                            text = label,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    if (status == HardeningStatus.NOT_TESTED) {
                        Text(
                            text = "Not Tested",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
