package com.example.ui.screens

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.ScanProfile
import com.example.scanner.DnsDohAnswer
import com.example.scanner.NetworkTelemetryHelper
import com.example.scanner.NetworkToolsRunner
import com.example.scanner.OuiLookupRepository
import com.example.scanner.OuiResolution
import com.example.scanner.SubnetInfo
import com.example.scanner.TracerouteHop
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskLowGreen
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

@Composable
fun TracerouteToolPanel(
    defaultTarget: String,
    useRootMode: Boolean
) {
    val scope = rememberCoroutineScope()
    var target by remember { mutableStateOf(defaultTarget.substringBefore("/").ifBlank { "1.1.1.1" }) }
    var running by remember { mutableStateOf(false) }
    var traceJob by remember { mutableStateOf<Job?>(null) }
    val hops = remember { mutableStateListOf<TracerouteHop>() }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Route, contentDescription = null, tint = ElectricCyan)
                Spacer(Modifier.width(8.dp))
                Text("Traceroute Path Analyzer", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
            }
            OutlinedTextField(
                value = target,
                onValueChange = { target = it },
                label = { Text("Destination Host or IP") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = {
                    if (running) {
                        traceJob?.cancel()
                        running = false
                    } else {
                        hops.clear()
                        running = true
                        traceJob = scope.launch {
                            NetworkToolsRunner.runTraceroute(target, maxHops = 16, useRoot = useRootMode)
                                .collect { hop -> hops.add(hop) }
                            running = false
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("traceroute_start_button")
            ) {
                Icon(if (running) Icons.Default.Stop else Icons.Default.PlayArrow, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text(if (running) "Stop Trace (Hop ${hops.size}/16)" else "Trace Route to Destination")
            }

            if (hops.isNotEmpty()) {
                TracerouteHopMapCanvas(hops = hops, running = running)
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                hops.forEach { hop ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = String.format("%02d", hop.hop),
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = ElectricCyan,
                            modifier = Modifier.width(30.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = hop.ip,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = if (hop.timedOut) MaterialTheme.colorScheme.onSurfaceVariant else if (hop.reachedTarget) RiskLowGreen else MaterialTheme.colorScheme.onSurface,
                                fontWeight = if (hop.reachedTarget) FontWeight.Bold else FontWeight.Normal
                            )
                            if (hop.hostname.isNotBlank()) {
                                Text(
                                    text = hop.hostname,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Text(
                            text = hop.rttMs?.let { "${it} ms" } ?: "* * *",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = if (hop.timedOut) RiskCriticalRed else RiskLowGreen
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TracerouteHopMapCanvas(
    hops: List<TracerouteHop>,
    running: Boolean
) {
    val infinite = rememberInfiniteTransition(label = "trace_hop_flow")
    val flow by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1400, easing = LinearEasing), RepeatMode.Restart),
        label = "hop_packet"
    )
    val textMeasurer = rememberTextMeasurer()
    val labelColor = MaterialTheme.colorScheme.onSurfaceVariant
    val bg = MaterialTheme.colorScheme.surfaceVariant
    val displayedHops = hops.takeLast(12)
    val nodeSpacingDp = 64.dp
    val totalWidthDp = (displayedHops.size * 64 + 60).dp

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(bg.copy(alpha = 0.55f))
            .horizontalScroll(rememberScrollState())
            .padding(vertical = 8.dp, horizontal = 10.dp)
    ) {
        Canvas(
            modifier = Modifier
                .width(totalWidthDp)
                .height(82.dp)
        ) {
            val cy = size.height * 0.44f
            val stepPx = nodeSpacingDp.toPx()
            val startX = 24.dp.toPx()

            // YOU anchor
            val points = listOf(Offset(startX, cy)) + displayedHops.mapIndexed { i, _ ->
                Offset(startX + (i + 1) * stepPx, cy)
            }

            for (i in 0 until points.lastIndex) {
                val a = points[i]
                val b = points[i + 1]
                val hop = displayedHops[i]
                drawLine(
                    color = if (hop.timedOut) RiskCriticalRed.copy(alpha = 0.45f) else ElectricCyan.copy(alpha = 0.55f),
                    start = a,
                    end = b,
                    strokeWidth = 2.dp.toPx(),
                    pathEffect = if (hop.timedOut) PathEffect.dashPathEffect(floatArrayOf(6f, 6f)) else null
                )
                if (running || !hop.timedOut) {
                    val px = a.x + (b.x - a.x) * flow
                    drawCircle(
                        color = if (hop.reachedTarget) RiskLowGreen else ElectricCyan,
                        radius = 2.6.dp.toPx(),
                        center = Offset(px, cy)
                    )
                }
            }

            // Draw YOU node
            drawCircle(color = ElectricCyan, radius = 8.dp.toPx(), center = points.first())
            val youTxt = textMeasurer.measure("YOU", TextStyle(color = ElectricCyan, fontSize = 8.5.sp, fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold))
            drawText(youTxt, topLeft = Offset(points.first().x - youTxt.size.width / 2f, cy + 12.dp.toPx()))

            // Draw hop nodes
            displayedHops.forEachIndexed { idx, hop ->
                val p = points[idx + 1]
                val color = when {
                    hop.reachedTarget -> RiskLowGreen
                    hop.timedOut -> RiskCriticalRed
                    else -> ElectricCyan
                }
                drawCircle(color = bg, radius = 9.dp.toPx(), center = p)
                drawCircle(color = color.copy(alpha = 0.25f), radius = 9.dp.toPx(), center = p)
                drawCircle(color = color, radius = 9.dp.toPx(), center = p, style = Stroke(width = 2.dp.toPx()))

                val hTxt = textMeasurer.measure("${hop.hop}", TextStyle(color = color, fontSize = 8.sp, fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold))
                drawText(hTxt, topLeft = Offset(p.x - hTxt.size.width / 2f, p.y - hTxt.size.height / 2f))

                val rttLabel = hop.rttMs?.let { "${it}ms" } ?: "* *"
                val rTxt = textMeasurer.measure(rttLabel, TextStyle(color = labelColor, fontSize = 8.sp, fontFamily = JetBrainsMonoFontFamily))
                drawText(rTxt, topLeft = Offset(p.x - rTxt.size.width / 2f, cy + 12.dp.toPx()))
            }
        }
    }
}

@Composable
fun SubnetCalculatorToolPanel(
    defaultTarget: String,
    onScanSubnet: (String, ScanProfile) -> Unit
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var cidrInput by remember {
        mutableStateOf(
            if ("/" in defaultTarget) defaultTarget else "${defaultTarget.ifBlank { "192.168.1.0" }}/24"
        )
    }
    var result by remember(cidrInput) { mutableStateOf(NetworkToolsRunner.calculateSubnet(cidrInput).getOrNull()) }
    var errorMsg by remember(cidrInput) { mutableStateOf(NetworkToolsRunner.calculateSubnet(cidrInput).exceptionOrNull()?.message) }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Calculate, contentDescription = null, tint = ElectricCyan)
                Spacer(Modifier.width(8.dp))
                Text("IPv4 CIDR & Subnet Calculator", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
            }
            OutlinedTextField(
                value = cidrInput,
                onValueChange = { cidrInput = it },
                label = { Text("IPv4 / Prefix (e.g. 192.168.1.0/24)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = JetBrainsMonoFontFamily),
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = false,
                    onClick = {
                        scope.launch {
                            NetworkToolsRunner.detectActiveLanSubnet(context)?.let { cidrInput = it }
                        }
                    },
                    label = { Text("My Active LAN") }
                )
                listOf("192.168.1.0/24", "10.0.0.0/16", "172.16.0.0/22").forEach { preset ->
                    FilterChip(
                        selected = cidrInput == preset,
                        onClick = { cidrInput = preset },
                        label = { Text(preset) }
                    )
                }
            }

            errorMsg?.let { Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.bodySmall) }

            result?.let { info: SubnetInfo ->
                SubnetKvRow("Normalized CIDR", info.cidrNormalized)
                SubnetKvRow("Network Address", info.networkIp)
                SubnetKvRow("Broadcast Address", info.broadcastIp)
                SubnetKvRow("Usable Host Range", "${info.firstHostIp} – ${info.lastHostIp}")
                SubnetKvRow("Usable Hosts", "${info.usableHosts} (Total ${info.totalAddresses})")
                SubnetKvRow("Subnet Mask", info.netmask)
                SubnetKvRow("Wildcard Mask", info.wildcardMask)
                SubnetKvRow("Scope / RFC Class", info.scopeLabel)
                SubnetKvRow("Binary Mask", info.binaryMask)

                Spacer(Modifier.height(4.dp))
                Button(
                    onClick = { onScanSubnet(info.cidrNormalized, ScanProfile.QUICK) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("subnet_scan_button")
                ) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Scan Subnet ${info.cidrNormalized}")
                }
            }
        }
    }
}

@Composable
fun DnsAndMacToolPanel(
    defaultTarget: String,
    defaultDnsProvider: String
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ouiRepo = remember(context) { OuiLookupRepository.createFromContext(context) }

    var domain by remember { mutableStateOf(defaultTarget.substringBefore("/").ifBlank { "cloudflare.com" }) }
    var selectedType by remember { mutableStateOf("A") }
    var selectedProvider by remember(defaultDnsProvider) { mutableStateOf(defaultDnsProvider) }
    var loadingDns by remember { mutableStateOf(false) }
    var dnsAnswers by remember { mutableStateOf<List<DnsDohAnswer>>(emptyList()) }
    var dnsError by remember { mutableStateOf<String?>(null) }

    var macInput by remember { mutableStateOf("A4:83:E7:12:34:56") }
    var cachedOuiCount by remember { mutableIntStateOf(0) }
    var macResolution by remember { mutableStateOf<OuiResolution?>(null) }
    var loadingOuiApi by remember { mutableStateOf(false) }
    val cleanMacHex = remember(macInput) { OuiLookupRepository.normalizeMacHex(macInput) }
    val isRandomizedMac = remember(cleanMacHex) {
        cleanMacHex.length >= 2 && cleanMacHex[1] in setOf('2', '6', 'A', 'E')
    }

    LaunchedEffect(macInput) {
        cachedOuiCount = ouiRepo.getCachedCount()
        macResolution = ouiRepo.resolveVendorAccurate(macInput, allowOnlineFallback = false)
    }

    val macVendor = macResolution?.vendor ?: NetworkTelemetryHelper.lookupVendor(macInput)

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Dns, contentDescription = null, tint = ElectricCyan)
                    Spacer(Modifier.width(8.dp))
                    Text("DNS-over-HTTPS (DoH) Record Inspector", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                }
                OutlinedTextField(
                    value = domain,
                    onValueChange = { domain = it },
                    label = { Text("Domain Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("A", "AAAA", "MX", "NS", "TXT", "CNAME").forEach { rt ->
                        FilterChip(selected = selectedType == rt, onClick = { selectedType = rt }, label = { Text(rt) })
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("Cloudflare (1.1.1.1)", "Google (8.8.8.8)", "Quad9 (9.9.9.9)").forEach { prov ->
                        FilterChip(selected = selectedProvider == prov, onClick = { selectedProvider = prov }, label = { Text(prov) })
                    }
                }
                Button(
                    onClick = {
                        loadingDns = true
                        dnsError = null
                        scope.launch {
                            NetworkToolsRunner.queryDnsDoh(domain, selectedType, selectedProvider)
                                .onSuccess { dnsAnswers = it }
                                .onFailure { dnsError = it.localizedMessage ?: "DoH lookup failed" }
                            loadingDns = false
                        }
                    },
                    enabled = !loadingDns,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("doh_query_button")
                ) {
                    if (loadingDns) CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    else Text("Query $selectedType Record via $selectedProvider")
                }

                dnsError?.let { Text(it, color = RiskCriticalRed, style = MaterialTheme.typography.bodySmall) }

                if (dnsAnswers.isNotEmpty()) {
                    dnsAnswers.forEach { ans ->
                        Text(
                            text = "[${ans.type}] ${ans.data} (TTL ${ans.ttl}s)",
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = RiskLowGreen
                        )
                    }
                }
            }
        }

        // Hybrid Room IEEE OUI DB + Online IEEE API Vendor & Randomization Lookup
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("MAC OUI IEEE Database & API Lookup", style = MaterialTheme.typography.titleMedium, color = ElectricCyan)
                Text(
                    text = "Local Room IEEE Registry: $cachedOuiCount cached OUI prefixes + live API fallback",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = macInput,
                    onValueChange = { macInput = it },
                    label = { Text("MAC / BSSID Address") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    modifier = Modifier.fillMaxWidth()
                )
                SubnetKvRow("Vendor / Manufacturer", macVendor)
                macResolution?.country?.takeIf { it.isNotBlank() }?.let { c ->
                    SubnetKvRow("Registered Country", c)
                }
                SubnetKvRow("OUI Block Prefix", cleanMacHex.take(6).chunked(2).joinToString(":").ifBlank { "N/A" })
                SubnetKvRow("Lookup Source", macResolution?.source ?: "LOCAL_FAST")
                SubnetKvRow("MAC Administration", if (isRandomizedMac) "Locally Administered (Randomized / Private)" else "Universal Burned-In Hardware OUI")
                SubnetKvRow("Format Valid", if (cleanMacHex.length == 12) "Valid 48-bit EUI-48" else "Incomplete (${cleanMacHex.length}/12 hex)")

                OutlinedButton(
                    onClick = {
                        loadingOuiApi = true
                        scope.launch {
                            macResolution = ouiRepo.resolveVendorAccurate(macInput, allowOnlineFallback = true)
                            cachedOuiCount = ouiRepo.getCachedCount()
                            loadingOuiApi = false
                        }
                    },
                    enabled = !loadingOuiApi && cleanMacHex.length >= 6 && !isRandomizedMac,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("oui_online_lookup_button")
                ) {
                    if (loadingOuiApi) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text("Querying Online IEEE OUI API...")
                    } else {
                        Text(if (isRandomizedMac) "Private Randomized MAC (No IEEE OUI)" else "Query Live IEEE OUI API & Save to DB")
                    }
                }
            }
        }
    }
}

@Composable
private fun SubnetKvRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(10.dp))
        Text(value, style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily), fontWeight = FontWeight.SemiBold)
    }
}
