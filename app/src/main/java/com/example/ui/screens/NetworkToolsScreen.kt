package com.example.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Http
import androidx.compose.material.icons.filled.NetworkPing
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.model.ScanProfile
import com.example.scanner.HttpEndpointProbe
import com.example.scanner.NetworkToolsRunner
import com.example.scanner.PingSample
import com.example.scanner.PortKnockResult
import com.example.scanner.PublicIpInfo
import com.example.scanner.RdapWhoisInfo
import com.example.scanner.SslQuickInfo
import com.example.ui.AppStrings
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskLowGreen
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun NetworkToolsScreen(
    strings: AppStrings,
    userAgent: String,
    defaultTarget: String,
    initialToolIndex: Int = 0,
    useRootMode: Boolean = false,
    dnsProvider: String = "Cloudflare (1.1.1.1)",
    speedTestPayloadMb: Int = 10,
    wifiAutoRefreshSec: Int = 0,
    onScanTarget: (String, ScanProfile) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier
) {
    var selectedTool by remember { mutableIntStateOf(initialToolIndex.coerceIn(0, 8)) }
    LaunchedEffect(initialToolIndex) {
        selectedTool = initialToolIndex.coerceIn(0, 8)
    }

    val toolLabels = listOf(
        "Speed Test" to Icons.Default.Speed,
        "Wi-Fi Scanner" to Icons.Default.Wifi,
        "Traceroute" to Icons.Default.Route,
        "Subnet Calc" to Icons.Default.Calculate,
        "DNS & MAC" to Icons.Default.Dns,
        "Ping & Jitter" to Icons.Default.NetworkPing,
        "WHOIS & My IP" to Icons.Default.Public,
        "HTTP & SSL" to Icons.Default.Http,
        "Port & WoL" to Icons.Default.PowerSettingsNew
    )

    Box(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier.widthIn(max = 720.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Build, contentDescription = null, tint = ElectricCyan)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = strings.toolsTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                toolLabels.forEachIndexed { idx, (label, icon) ->
                    FilterChip(
                        selected = selectedTool == idx,
                        onClick = { selectedTool = idx },
                        leadingIcon = { Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text(label) },
                        modifier = Modifier.testTag("tool_chip_$idx")
                    )
                }
            }

            when (selectedTool) {
                0 -> SpeedTestToolPanel(defaultPayloadMb = speedTestPayloadMb)
                1 -> WifiScannerToolPanel(defaultAutoRefreshSec = wifiAutoRefreshSec)
                2 -> TracerouteToolPanel(defaultTarget = defaultTarget, useRootMode = useRootMode)
                3 -> SubnetCalculatorToolPanel(defaultTarget = defaultTarget, onScanSubnet = onScanTarget)
                4 -> DnsAndMacToolPanel(defaultTarget = defaultTarget, defaultDnsProvider = dnsProvider)
                5 -> PingLatencyTool(defaultTarget = defaultTarget)
                6 -> RdapWhoisTool(defaultTarget = defaultTarget)
                7 -> HttpRedirectTool(defaultTarget = defaultTarget, userAgent = userAgent)
                8 -> PortKnockAndWolTool(defaultTarget = defaultTarget)
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun PingLatencyTool(defaultTarget: String) {
    val scope = rememberCoroutineScope()
    var host by remember { mutableStateOf(defaultTarget.substringBefore("/").ifBlank { "1.1.1.1" }) }
    var portStr by remember { mutableStateOf("443") }
    var isRunning by remember { mutableStateOf(false) }
    var pingJob by remember { mutableStateOf<Job?>(null) }
    val samples = remember { mutableStateListOf<PingSample>() }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Live Latency & Jitter Monitor", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("Host / IP") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = portStr,
                    onValueChange = { portStr = it.filter { c -> c.isDigit() }.take(5) },
                    label = { Text("TCP Fallback") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.width(120.dp)
                )
            }

            Button(
                onClick = {
                    if (isRunning) {
                        pingJob?.cancel()
                        isRunning = false
                    } else {
                        samples.clear()
                        isRunning = true
                        val port = portStr.toIntOrNull()?.coerceIn(1, 65535) ?: 443
                        pingJob = scope.launch {
                            for (seq in 1..12) {
                                val sample = NetworkToolsRunner.pingOnce(host, seq, port)
                                samples.add(sample)
                                delay(750L)
                            }
                            isRunning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth().testTag("ping_start_button")
            ) {
                if (isRunning) {
                    Icon(Icons.Default.Stop, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Stop Ping (${samples.size}/12)")
                } else {
                    Icon(Icons.Default.NetworkPing, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Run 12-Packet Latency Probe")
                }
            }

            if (samples.isNotEmpty()) {
                val okSamples = samples.filter { it.reachable }
                val avg = if (okSamples.isNotEmpty()) okSamples.map { it.rttMs }.average().toInt() else 0
                val min = okSamples.minOfOrNull { it.rttMs } ?: 0
                val max = okSamples.maxOfOrNull { it.rttMs } ?: 0
                val loss = ((samples.size - okSamples.size) * 100) / samples.size

                Text(
                    text = "Min: ${min}ms  •  Avg: ${avg}ms  •  Max: ${max}ms  •  Loss: $loss%",
                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = if (loss > 20) RiskCriticalRed else RiskLowGreen
                )

                val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(118.dp)
                        .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                        .padding(10.dp)
                ) {
                    val dash = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))
                    drawLine(gridColor, Offset(0f, size.height * 0.25f), Offset(size.width, size.height * 0.25f), 1.dp.toPx(), pathEffect = dash)
                    drawLine(gridColor, Offset(0f, size.height * 0.55f), Offset(size.width, size.height * 0.55f), 1.dp.toPx(), pathEffect = dash)
                    if (samples.size >= 2) {
                        val maxY = (samples.maxOf { it.rttMs }.coerceAtLeast(20L)).toFloat()
                        val linePath = Path()
                        val fillPath = Path()
                        samples.forEachIndexed { i, s ->
                            val x = (i.toFloat() / (samples.size - 1).coerceAtLeast(1)) * size.width
                            val y = size.height - ((s.rttMs.toFloat() / maxY) * size.height * 0.85f) - 4f
                            if (i == 0) {
                                linePath.moveTo(x, y)
                                fillPath.moveTo(x, size.height)
                                fillPath.lineTo(x, y)
                            } else {
                                linePath.lineTo(x, y)
                                fillPath.lineTo(x, y)
                            }
                            if (i == samples.lastIndex) {
                                fillPath.lineTo(x, size.height)
                                fillPath.close()
                            }
                        }
                        drawPath(
                            path = fillPath,
                            brush = Brush.verticalGradient(
                                colors = listOf(ElectricCyan.copy(alpha = 0.28f), Color.Transparent)
                            )
                        )
                        drawPath(linePath, color = ElectricCyan, style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round))
                        samples.forEachIndexed { i, s ->
                            val x = (i.toFloat() / (samples.size - 1).coerceAtLeast(1)) * size.width
                            val y = size.height - ((s.rttMs.toFloat() / maxY) * size.height * 0.85f) - 4f
                            val ptColor = if (s.reachable) ElectricCyan else RiskCriticalRed
                            if (i == samples.lastIndex) {
                                drawCircle(color = ptColor.copy(alpha = 0.3f), radius = 8.dp.toPx(), center = Offset(x, y))
                            }
                            drawCircle(color = ptColor, radius = 4.dp.toPx(), center = Offset(x, y))
                        }
                    }
                }

                samples.takeLast(6).reversed().forEach { s ->
                    Text(
                        text = "#${s.seq} ${s.resolvedIp} [${s.method}] -> ${if (s.reachable) "${s.rttMs} ms" else "Timed out"}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = if (s.reachable) MaterialTheme.colorScheme.onSurface else RiskCriticalRed
                    )
                }
            }
        }
    }
}

@Composable
private fun RdapWhoisTool(defaultTarget: String) {
    val scope = rememberCoroutineScope()
    var target by remember { mutableStateOf(defaultTarget.substringBefore("/").ifBlank { "8.8.8.8" }) }
    var loading by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<RdapWhoisInfo?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    var publicIpLoading by remember { mutableStateOf(false) }
    var publicIpInfo by remember { mutableStateOf<PublicIpInfo?>(null) }
    var publicIpError by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("My Public IP & ISP Telemetry", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                OutlinedButton(
                    onClick = {
                        publicIpLoading = true
                        publicIpError = null
                        scope.launch {
                            NetworkToolsRunner.fetchPublicIpInfo()
                                .onSuccess {
                                    publicIpInfo = it
                                    if (it.ip.isNotBlank()) target = it.ip
                                }
                                .onFailure { publicIpError = it.localizedMessage ?: "Failed to detect public IP" }
                            publicIpLoading = false
                        }
                    },
                    enabled = !publicIpLoading,
                    modifier = Modifier.fillMaxWidth().testTag("my_public_ip_button")
                ) {
                    if (publicIpLoading) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    else Text("Check My Public WAN IP & ISP")
                }
                publicIpError?.let { Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.bodySmall) }
                publicIpInfo?.let { ip ->
                    Text("Public IP: ${ip.ip}", style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily), color = RiskLowGreen)
                    Text("ISP / ASN: ${ip.org}", style = MaterialTheme.typography.bodySmall)
                    Text("Location: ${listOf(ip.city, ip.region, ip.country).filter { it.isNotBlank() }.joinToString(", ")}", style = MaterialTheme.typography.bodySmall)
                    if (ip.hostname.isNotBlank()) {
                        Text("Hostname: ${ip.hostname}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("WHOIS / RDAP & ASN Lookup", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                OutlinedTextField(
                    value = target,
                    onValueChange = { target = it },
                    label = { Text("Public IP or Domain") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        loading = true
                        error = null
                        scope.launch {
                            NetworkToolsRunner.lookupRdapWhois(target)
                                .onSuccess { result = it }
                                .onFailure { error = it.localizedMessage ?: "RDAP lookup failed" }
                            loading = false
                        }
                    },
                    enabled = !loading,
                    modifier = Modifier.fillMaxWidth().testTag("whois_lookup_button")
                ) {
                    if (loading) CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    else Text("Query Live RDAP Registry")
                }

                error?.let { Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.bodySmall) }

                result?.let { info ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("IP: ${info.ip} (PTR: ${info.reverseDns})", style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily))
                        Text("Organization: ${info.organization}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                        Text("Handle: ${info.handle}  •  Net: ${info.name}", style = MaterialTheme.typography.bodySmall)
                        Text("CIDR: ${info.cidr}  •  Country: ${info.country}", style = MaterialTheme.typography.bodySmall)
                        Text("Registered: ${info.registrationDate}  •  Updated: ${info.lastChangedDate}", style = MaterialTheme.typography.labelSmall)
                        if (info.abuseContacts.isNotEmpty()) {
                            Text("Contacts: ${info.abuseContacts.joinToString()}", style = MaterialTheme.typography.labelSmall, color = ElectricCyan)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HttpRedirectTool(defaultTarget: String, userAgent: String) {
    val scope = rememberCoroutineScope()
    var urlInput by remember { mutableStateOf("https://${defaultTarget.substringBefore("/").ifBlank { "example.com" }}") }
    var loading by remember { mutableStateOf(false) }
    var probe by remember { mutableStateOf<HttpEndpointProbe?>(null) }
    var sslInfo by remember { mutableStateOf<SslQuickInfo?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("HTTP(S) Redirect, Header & TLS Cert Probe", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = { Text("Target URL or Host") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        loading = true
                        error = null
                        scope.launch {
                            NetworkToolsRunner.inspectHttpEndpoint(urlInput, userAgent)
                                .onSuccess { probe = it }
                                .onFailure { error = it.localizedMessage ?: "HTTP probe failed" }
                            loading = false
                        }
                    },
                    enabled = !loading,
                    modifier = Modifier.weight(1f).testTag("http_trace_button")
                ) {
                    if (loading) CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    else Text("Trace HTTP")
                }
                OutlinedButton(
                    onClick = {
                        loading = true
                        error = null
                        scope.launch {
                            NetworkToolsRunner.inspectSslCertificate(urlInput)
                                .onSuccess { sslInfo = it }
                                .onFailure { error = it.localizedMessage ?: "TLS check failed" }
                            loading = false
                        }
                    },
                    enabled = !loading,
                    modifier = Modifier.weight(1f).testTag("ssl_quick_check_button")
                ) {
                    Text("Inspect SSL")
                }
            }

            error?.let { Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.bodySmall) }

            sslInfo?.let { cert ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text("TLS Certificate (${cert.protocol})", style = MaterialTheme.typography.labelLarge, color = ElectricCyan)
                    Text("Subject: ${cert.subject}", style = MaterialTheme.typography.labelSmall)
                    Text("Issuer: ${cert.issuer}", style = MaterialTheme.typography.labelSmall)
                    Text("Expires in: ${cert.daysRemaining} days (${cert.validUntil})", style = MaterialTheme.typography.labelSmall, color = if (cert.daysRemaining < 30) RiskCriticalRed else RiskLowGreen)
                    Text("Cipher: ${cert.cipherSuite}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                    if (cert.sanList.isNotEmpty()) {
                        Text("SANs: ${cert.sanList.take(5).joinToString()}", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }

            probe?.let { res ->
                Text("Final: HTTP ${res.statusCode} in ${res.latencyMs}ms • ${res.tlsInfo}", color = RiskLowGreen, style = MaterialTheme.typography.labelMedium)
                if (res.redirects.size > 1) {
                    Text("Redirect Chain:", style = MaterialTheme.typography.labelLarge)
                    res.redirects.forEachIndexed { idx, hop ->
                        Text("${idx + 1}. [${hop.statusCode}] ${hop.url}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                    }
                }
                Text("Response Headers (${res.headers.size}):", style = MaterialTheme.typography.labelLarge)
                res.headers.take(18).forEach { (k, v) ->
                    Text("$k: $v", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                }
            }
        }
    }
}

@Composable
private fun PortKnockAndWolTool(defaultTarget: String) {
    val scope = rememberCoroutineScope()
    var host by remember { mutableStateOf(defaultTarget.substringBefore("/").ifBlank { "192.168.1.1" }) }
    var portStr by remember { mutableStateOf("22") }
    var knockResult by remember { mutableStateOf<PortKnockResult?>(null) }

    var macInput by remember { mutableStateOf("AA:BB:CC:DD:EE:FF") }
    var broadcastInput by remember { mutableStateOf("255.255.255.255") }
    var wolStatus by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Single-Port Knock & Reverse DNS", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text("Host / IP") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = portStr,
                        onValueChange = { portStr = it.filter { c -> c.isDigit() }.take(5) },
                        label = { Text("Port") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.width(100.dp)
                    )
                }
                Button(
                    onClick = {
                        val p = portStr.toIntOrNull()?.coerceIn(1, 65535) ?: 22
                        scope.launch {
                            knockResult = NetworkToolsRunner.probeSinglePort(host, p)
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Probe TCP Port & Banner")
                }
                knockResult?.let { r ->
                    Text(
                        text = "${r.ip}:${r.port} (${r.reverseDns}) — ${if (r.open) "OPEN" else "CLOSED/FILTERED"} (${r.rttMs}ms)",
                        color = if (r.open) RiskLowGreen else RiskCriticalRed,
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily)
                    )
                    if (r.banner.isNotBlank()) {
                        Text("Banner: ${r.banner}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Wake-on-LAN (Magic Packet)", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                OutlinedTextField(
                    value = macInput,
                    onValueChange = { macInput = it },
                    label = { Text("Target MAC Address") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = broadcastInput,
                    onValueChange = { broadcastInput = it },
                    label = { Text("Broadcast IP") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            NetworkToolsRunner.sendWakeOnLan(macInput, broadcastInput)
                                .onSuccess { wolStatus = it }
                                .onFailure { wolStatus = it.localizedMessage }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Send Magic Packet (UDP/9)")
                }
                wolStatus?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = ElectricCyan)
                }
            }
        }
    }
}
