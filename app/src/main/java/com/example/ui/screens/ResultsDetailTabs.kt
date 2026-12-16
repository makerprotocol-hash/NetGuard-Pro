package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.export.ReportExporter
import com.example.model.HeaderStatus
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.ScanReport
import com.example.ui.AiReportUiState
import com.example.ui.AppStrings
import com.example.ui.components.MarkdownViewer
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.ui.theme.RiskMediumYellow

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PortsTab(report: ScanReport) {
    var selectedPort by remember { mutableStateOf<PortResult?>(null) }
    var filterMode by remember { mutableStateOf("OPEN") }
    var portQuery by remember { mutableStateOf("") }

    val displayed = remember(report.ports, filterMode, portQuery) {
        val base = when (filterMode) {
            "ALL" -> report.ports
            "CVE" -> report.ports.filter { it.cveMatches.isNotEmpty() }
            "WEB" -> report.ports.filter { it.state == PortState.OPEN && it.port in setOf(80, 443, 8000, 8008, 8080, 8443) }
            else -> report.ports.filter { it.state == PortState.OPEN }
        }
        val q = portQuery.trim()
        if (q.isBlank()) base else base.filter {
            it.port.toString().contains(q) ||
                it.service.contains(q, ignoreCase = true) ||
                it.banner.contains(q, ignoreCase = true)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = portQuery,
                onValueChange = { portQuery = it },
                placeholder = { Text("Search port, service, or banner...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("ports_search_input"),
                shape = RoundedCornerShape(12.dp)
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(
                    "OPEN" to "Open (${report.openPorts.size})",
                    "ALL" to "All (${report.ports.size})",
                    "CVE" to "With CVEs",
                    "WEB" to "Web / TLS"
                ).forEach { (key, label) ->
                    FilterChip(
                        selected = filterMode == key,
                        onClick = { filterMode = key },
                        label = { Text(label) }
                    )
                }
            }
        }

        if (displayed.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = "No open TCP ports detected in this profile.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(displayed, key = { "${it.hostIp}:${it.port}" }) { port ->
                    val stateColor = when (port.state) {
                        PortState.OPEN -> RiskLowGreen
                        PortState.FILTERED -> RiskMediumYellow
                        PortState.CLOSED -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp))
                            .clickable { selectedPort = port }
                            .testTag("port_row_${port.port}")
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${port.port}",
                                style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = ElectricCyan,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.width(64.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = port.service,
                                    style = MaterialTheme.typography.titleMedium
                                )
                                if (port.banner.isNotBlank()) {
                                    Text(
                                        text = port.banner,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1
                                    )
                                }
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text(
                                    text = port.state.name,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = stateColor,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "${port.responseTimeMs} ms",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (port.cveMatches.isNotEmpty()) {
                                    Text(
                                        text = "${port.cveMatches.size} CVE",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = RiskCriticalRed,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        }
                    }
                }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }

    selectedPort?.let { port ->
        val context = LocalContext.current
        ModalBottomSheet(onDismissRequest = { selectedPort = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Port ${port.port}/tcp (${port.service})",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text("Host: ${port.hostIp}  •  State: ${port.state.name}  •  RTT: ${port.responseTimeMs} ms")
                if (port.banner.isNotBlank()) {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                        Text(
                            text = port.banner,
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
                if (port.cveMatches.isNotEmpty()) {
                    Text(
                        text = "Matched CVEs (${port.cveMatches.size})",
                        style = MaterialTheme.typography.titleMedium,
                        color = RiskCriticalRed
                    )
                    port.cveMatches.forEach { cve ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.08f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(
                                    text = "${cve.cveId} • CVSS ${cve.cvss}",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = RiskCriticalRed,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(cve.description, style = MaterialTheme.typography.bodySmall)
                                Text(
                                    text = "Affected: ${cve.affected}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (cve.patchUrl.startsWith("https://")) {
                                    TextButton(onClick = {
                                        runCatching {
                                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(cve.patchUrl)))
                                        }
                                    }) {
                                        Text("Open Advisory")
                                    }
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
fun SslTlsTab(report: ScanReport) {
    if (report.sslFindings.isEmpty()) {
        EmptyTabMessage(Icons.Default.Lock, "No TLS services audited or open on this target.")
        return
    }
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(report.sslFindings) { ssl ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "TLS Port ${ssl.port}",
                            style = MaterialTheme.typography.titleMedium,
                            color = ElectricCyan,
                            fontWeight = FontWeight.Bold
                        )
                        val expColor = if (ssl.expired) RiskCriticalRed else if (ssl.daysRemaining < 30) RiskHighOrange else RiskLowGreen
                        Text(
                            text = if (ssl.expired) "EXPIRED" else "${ssl.daysRemaining} days left",
                            style = MaterialTheme.typography.labelMedium,
                            color = expColor,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    KeyValueLine("Subject", ssl.subject)
                    KeyValueLine("Issuer", ssl.issuer)
                    KeyValueLine("Valid Until", "${ssl.validUntil} (${ssl.signatureAlgorithm})")
                    KeyValueLine("Serial", ssl.serialNumber)
                    if (ssl.sanList.isNotEmpty()) {
                        KeyValueLine("SANs", ssl.sanList.take(5).joinToString())
                    }
                    KeyValueLine("Protocols", ssl.supportedProtocols.joinToString())
                    if (ssl.weakProtocols.isNotEmpty()) {
                        Text(
                            text = "HIGH RISK: Weak protocols enabled (${ssl.weakProtocols.joinToString()})",
                            color = RiskHighOrange,
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                    if (ssl.weakCiphers.isNotEmpty()) {
                        Text(
                            text = "CRITICAL: Weak ciphers (${ssl.weakCiphers.joinToString()})",
                            color = RiskCriticalRed,
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                    if (ssl.selfSigned) {
                        Text("WARN: Self-signed certificate detected", color = RiskMediumYellow, style = MaterialTheme.typography.labelMedium)
                    }
                    if (!ssl.hostnameMatch) {
                        Text("WARN: Certificate hostname mismatch", color = RiskHighOrange, style = MaterialTheme.typography.labelMedium)
                    }
                    if (ssl.ctLogEntriesCount > 0) {
                        KeyValueLine("CT Logs (crt.sh)", "${ssl.ctLogEntriesCount} entries • ${ssl.ctIssuers.joinToString()}")
                    }
                }
            }
        }
    }
}

@Composable
fun HttpHeadersTab(report: ScanReport) {
    if (report.httpHeadersAudits.isEmpty()) {
        EmptyTabMessage(Icons.Default.Description, "No HTTP/HTTPS endpoints responded for security header analysis.")
        return
    }
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(report.httpHeadersAudits) { audit ->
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
                        Column(modifier = Modifier.weight(1f)) {
                            Text(audit.url, style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                            Text("HTTP ${audit.statusCode} • Server: ${audit.serverBanner}", style = MaterialTheme.typography.bodySmall)
                        }
                        Text(
                            text = "${audit.score}/100",
                            style = MaterialTheme.typography.titleLarge,
                            color = if (audit.score >= 75) RiskLowGreen else if (audit.score >= 45) RiskMediumYellow else RiskCriticalRed,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    audit.checks.forEach { ch ->
                        val statusColor = when (ch.status) {
                            HeaderStatus.PASS -> RiskLowGreen
                            HeaderStatus.WARN -> RiskMediumYellow
                            HeaderStatus.FAIL -> RiskCriticalRed
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f), RoundedCornerShape(8.dp))
                                .padding(10.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Text(
                                text = ch.status.name,
                                style = MaterialTheme.typography.labelSmall,
                                color = statusColor,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.width(44.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = ch.headerName,
                                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily)
                                )
                                Text(
                                    text = ch.value ?: ch.recommendation,
                                    style = MaterialTheme.typography.bodySmall,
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
fun DnsTab(report: ScanReport) {
    val dns = report.dnsResult
    if (dns == null) {
        EmptyTabMessage(Icons.Default.Dns, "DNS resolver module disabled or no DNS data available.")
        return
    }
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Domain: ${dns.domain}", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                    Text(
                        text = "DNSSEC (RRSIG): ${if (dns.dnssecValidated) "VALIDATED" else "Not Detected"}  •  DoH Cross-Check: ${if (dns.dohCrossVerified) "Verified" else "Local"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    if (dns.resolvedIps.isNotEmpty()) {
                        KeyValueLine("Resolved IPs", dns.resolvedIps.joinToString())
                    }
                }
            }
        }
        items(dns.records) { rec ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(10.dp))
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = rec.type,
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = ElectricCyan,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.width(64.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = rec.value,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily)
                        )
                        Text(
                            text = "TTL: ${rec.ttl}s",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun LocalNetworkTab(report: ScanReport) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        report.wifiFingerprint?.let { w ->
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Wifi, contentDescription = null, tint = ElectricCyan)
                            Spacer(Modifier.width(8.dp))
                            Text("Wi-Fi Fingerprint", style = MaterialTheme.typography.titleMedium)
                        }
                        KeyValueLine("SSID / BSSID", "${w.ssid} (${w.bssid})")
                        KeyValueLine("Security", w.securityType)
                        val radioSummary = buildList {
                            if (w.bandLabel.isNotBlank() && w.bandLabel != "Unknown") add(w.bandLabel)
                            if (w.channel > 0) add("Ch ${w.channel}")
                            if (w.rssiDbm < 0) add("${w.rssiDbm} dBm")
                            if (w.linkSpeedMbps > 0) add("${w.linkSpeedMbps} Mbps")
                        }.joinToString(" • ").ifBlank { "Radio details restricted by OS" }
                        KeyValueLine("Radio", radioSummary)
                        KeyValueLine("Local / Gateway", "${w.localIp} -> ${w.gatewayIp}")
                        w.riskFlag?.let {
                            Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
        }

        report.routerAudit?.let { r ->
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Router, contentDescription = null, tint = ElectricCyan)
                            Spacer(Modifier.width(8.dp))
                            Text("Gateway Router Audit (${r.gatewayIp})", style = MaterialTheme.typography.titleMedium)
                        }
                        KeyValueLine("Vendor / Firmware", "${r.vendorGuess} • ${r.firmwareHint}")
                        KeyValueLine("Admin Portal", if (r.adminReachable) "${r.pageTitle} (${r.serverBanner})" else "Not exposed on 80/8080")
                        KeyValueLine("UPnP Enabled", if (r.upnpEnabled) "Yes (Detected)" else "No")
                        Text(r.credentialAuditAdvisory, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        item {
            Text(
                text = "UPnP / SSDP Devices (${report.upnpDevices.size}) & mDNS (${report.mdnsServices.size})",
                style = MaterialTheme.typography.titleMedium,
                color = ElectricCyan
            )
        }
        items(report.upnpDevices) { u ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                    Text("${u.friendlyName} (${u.ip})", style = MaterialTheme.typography.titleMedium)
                    Text("${u.manufacturer} • ${u.modelName} • Ports: ${u.advertisedPorts.joinToString()}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        items(report.mdnsServices) { m ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                    Text("${m.serviceName} (${m.serviceType})", style = MaterialTheme.typography.titleMedium)
                    Text("${m.hostIp}:${m.port}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Bluetooth, contentDescription = null, tint = ElectricCyan)
                Spacer(Modifier.width(8.dp))
                Text("Bluetooth LE Devices (${report.bluetoothDevices.size})", style = MaterialTheme.typography.titleMedium)
            }
        }
        items(report.bluetoothDevices) { b ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(b.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "${b.address} • ${if (b.paired) "Paired" else "Unpaired"}",
                            style = MaterialTheme.typography.bodySmall,
                            color = if (b.paired) MaterialTheme.colorScheme.onSurfaceVariant else RiskMediumYellow
                        )
                    }
                    Text(
                        text = if (b.rssi < 0) "${b.rssi} dBm" else "Not nearby",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (b.rssi < 0) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
fun AiAnalysisTab(
    strings: AppStrings,
    report: ScanReport,
    aiState: AiReportUiState,
    onRegenerate: (String?) -> Unit,
    usingPersonalGeminiKey: Boolean = false,
    onConfigureAiKey: () -> Unit = {}
) {
    val clipboard = LocalClipboardManager.current
    val currentText = when (aiState) {
        is AiReportUiState.Streaming -> aiState.markdown
        is AiReportUiState.Success -> aiState.markdown
        else -> report.aiReport.orEmpty()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                .padding(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = if (usingPersonalGeminiKey) {
                    "Engine: Personal Gemini Key"
                } else {
                    "Engine: Built-in Firebase AI"
                },
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                color = if (usingPersonalGeminiKey) RiskLowGreen else ElectricCyan,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.testTag("ai_engine_indicator")
            )
            TextButton(
                onClick = onConfigureAiKey,
                modifier = Modifier.testTag("ai_engine_settings_button")
            ) {
                Icon(Icons.Default.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text(if (usingPersonalGeminiKey) "Manage Key" else "Use Own Key")
            }
        }

        Spacer(Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = { onRegenerate("Provide a deeper attacker lateral-movement & exploit chain perspective.") },
                enabled = aiState !is AiReportUiState.Loading && aiState !is AiReportUiState.Streaming,
                modifier = Modifier.weight(1f).testTag("regenerate_ai_button")
            ) {
                Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(strings.regenerateAi)
            }
            OutlinedButton(
                onClick = {
                    if (currentText.isNotBlank()) {
                        clipboard.setText(AnnotatedString(currentText))
                    }
                },
                enabled = currentText.isNotBlank(),
                modifier = Modifier.weight(1f).testTag("copy_ai_button")
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(strings.copyReport)
            }
        }

        Spacer(Modifier.height(12.dp))

        Box(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
        ) {
            when (aiState) {
                is AiReportUiState.Idle -> {
                    if (currentText.isNotBlank()) {
                        MarkdownViewer(markdown = currentText)
                    } else {
                        Button(onClick = { onRegenerate(null) }) {
                            Text("Generate AI Vulnerability Report")
                        }
                    }
                }
                is AiReportUiState.Loading -> {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        CircularProgressIndicator(color = ElectricCyan)
                        Spacer(Modifier.height(12.dp))
                        Text("NetGuard Pro AI Vulnerability Analyst is analyzing telemetry & CVE vectors...")
                    }
                }
                is AiReportUiState.Streaming -> {
                    MarkdownViewer(markdown = aiState.markdown, isStreaming = true)
                }
                is AiReportUiState.Success -> {
                    MarkdownViewer(markdown = aiState.markdown, isStreaming = false)
                }
                is AiReportUiState.Error -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.14f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("AI Analysis Error", color = RiskCriticalRed, fontWeight = FontWeight.Bold)
                            Text(aiState.message, style = MaterialTheme.typography.bodySmall)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = { onRegenerate(null) },
                                    modifier = Modifier.testTag("retry_ai_button")
                                ) {
                                    Text("Retry")
                                }
                                OutlinedButton(
                                    onClick = onConfigureAiKey,
                                    modifier = Modifier.testTag("configure_gemini_key_button")
                                ) {
                                    Text("Configure Own Gemini Key")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ExportTab(report: ScanReport) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var redactSensitive by rememberSaveable { mutableStateOf(false) }
    var isExporting by remember { mutableStateOf(false) }
    var exportMessage by remember { mutableStateOf<String?>(null) }

    val shareUrl = remember(report.localId, report.cloudId, redactSensitive) {
        ReportExporter.buildReportShareUrl(report, redactSensitive)
    }
    val qrBitmap = remember(shareUrl) { ReportExporter.generateQrCodeBitmap(shareUrl, 480) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = "Privacy-Redacted Export (GitHub/Forum Safe)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Masks private LAN IPs, MAC addresses, and Wi-Fi SSIDs before exporting or sharing.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = redactSensitive,
                    onCheckedChange = { redactSensitive = it },
                    modifier = Modifier.testTag("redact_export_switch")
                )
            }
        }

        if (!exportMessage.isNullOrBlank()) {
            Text(
                text = exportMessage!!,
                style = MaterialTheme.typography.labelMedium,
                color = ElectricCyan,
                modifier = Modifier.testTag("export_status_message")
            )
        }

        Button(
            enabled = !isExporting,
            onClick = {
                scope.launch {
                    isExporting = true
                    exportMessage = null
                    val fileResult = runCatching {
                        withContext(Dispatchers.IO) {
                            ReportExporter.exportPdfFile(context, report, redactSensitive)
                        }
                    }
                    isExporting = false
                    fileResult.onSuccess { pdf ->
                        val shared = ReportExporter.shareFile(context, pdf, "application/pdf", "Share Branded PDF Report")
                        exportMessage = if (shared) "PDF ready: ${pdf.name}" else "PDF saved to cache: ${pdf.name}"
                    }.onFailure {
                        exportMessage = "Failed to generate PDF report."
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("export_pdf_button")
        ) {
            Icon(Icons.Default.PictureAsPdf, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text(if (isExporting) "Generating Report..." else "Export Multi-Page PDF Report")
        }

        OutlinedButton(
            enabled = !isExporting,
            onClick = {
                scope.launch {
                    isExporting = true
                    val fileResult = runCatching {
                        withContext(Dispatchers.IO) {
                            ReportExporter.exportTextFile(context, report, redactSensitive)
                        }
                    }
                    isExporting = false
                    fileResult.onSuccess { txt ->
                        val shared = ReportExporter.shareFile(context, txt, "text/plain", "Share Plain-Text Report")
                        exportMessage = if (shared) "Text report ready: ${txt.name}" else "Saved to cache: ${txt.name}"
                    }.onFailure {
                        exportMessage = "Failed to write text report."
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("export_txt_button")
        ) {
            Icon(Icons.Default.Description, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Export Plain Text (.txt)")
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                enabled = !isExporting,
                onClick = {
                    scope.launch {
                        isExporting = true
                        val fileResult = runCatching {
                            withContext(Dispatchers.IO) {
                                ReportExporter.exportJsonFile(context, report, redactSensitive)
                            }
                        }
                        isExporting = false
                        fileResult.onSuccess { json ->
                            val shared = ReportExporter.shareFile(context, json, "application/json", "Share Full JSON Telemetry")
                            exportMessage = if (shared) "JSON ready: ${json.name}" else "Saved to cache: ${json.name}"
                        }.onFailure {
                            exportMessage = "Failed to export JSON."
                        }
                    }
                },
                modifier = Modifier.weight(1f).height(50.dp).testTag("export_json_button")
            ) {
                Text("Export JSON")
            }
            OutlinedButton(
                enabled = !isExporting,
                onClick = {
                    scope.launch {
                        isExporting = true
                        val fileResult = runCatching {
                            withContext(Dispatchers.IO) {
                                ReportExporter.exportCsvFile(context, report, redactSensitive)
                            }
                        }
                        isExporting = false
                        fileResult.onSuccess { csv ->
                            val shared = ReportExporter.shareFile(context, csv, "text/csv", "Share Ports CSV")
                            exportMessage = if (shared) "CSV ready: ${csv.name}" else "Saved to cache: ${csv.name}"
                        }.onFailure {
                            exportMessage = "Failed to export CSV."
                        }
                    }
                },
                modifier = Modifier.weight(1f).height(50.dp).testTag("export_csv_button")
            ) {
                Text("Export CSV")
            }
        }

        OutlinedButton(
            enabled = !isExporting,
            onClick = {
                val summary = ReportExporter.buildPlainTextReport(report, redactSensitive)
                val shared = ReportExporter.sharePlainText(context, summary, "NetGuard Pro Audit: ${report.target}")
                if (!shared) exportMessage = "No share handler available on this device."
            },
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("share_summary_button")
        ) {
            Icon(Icons.Default.Share, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Share Report Summary")
        }

        if (qrBitmap != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("Report QR Code (Offline Summary)", style = MaterialTheme.typography.titleMedium)
                    Image(
                        bitmap = qrBitmap.asImageBitmap(),
                        contentDescription = "QR code linking to scan report",
                        modifier = Modifier.size(190.dp)
                    )
                    Text(
                        text = shareUrl,
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun KeyValueLine(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = "$label: ",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun EmptyTabMessage(icon: androidx.compose.ui.graphics.vector.ImageVector, msg: String) {
    Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(48.dp))
            Spacer(Modifier.height(10.dp))
            Text(msg, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
