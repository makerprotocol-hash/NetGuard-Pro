package com.example.export

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import androidx.core.content.FileProvider
import com.example.model.ScanJsonSerializer
import com.example.model.ScanReport
import com.example.scanner.ThreatScoreCalculator
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportExporter {

    private val privateIpv4Regex = Regex(
        "\\b(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|169\\.254\\.\\d{1,3}\\.\\d{1,3})\\b"
    )
    private val macRegex = Regex("\\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b")

    fun generateQrCodeBitmap(content: String, sizePx: Int = 512): Bitmap? = runCatching {
        val hints = mapOf(EncodeHintType.MARGIN to 1)
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        bmp
    }.getOrNull()

    fun maskPrivateIpv4(ip: String): String {
        val trimmed = ip.trim()
        if (!privateIpv4Regex.matches(trimmed)) return ip
        val octets = trimmed.split(".")
        return if (octets.size == 4) "${octets[0]}.${octets[1]}.***.***" else "***.***.***.***"
    }

    fun maskMacAddress(mac: String): String {
        val sep = if (mac.contains("-")) "-" else ":"
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US)
        if (hex.length != 12) return "**:**:**:**:**:**"
        val bytes = hex.chunked(2)
        return "${bytes[0]}$sep${bytes[1]}$sep${bytes[2]}${sep}**${sep}**$sep${bytes[5]}"
    }

    fun maskSensitiveText(text: String): String {
        var out = privateIpv4Regex.replace(text) { m -> maskPrivateIpv4(m.value) }
        out = macRegex.replace(out) { m -> maskMacAddress(m.value) }
        return out
    }

    fun redactReport(report: ScanReport): ScanReport {
        val maskedTarget = maskSensitiveText(report.target)
        val maskedResolved = maskPrivateIpv4(report.resolvedTargetIp)
        return report.copy(
            target = maskedTarget,
            resolvedTargetIp = maskedResolved,
            summary = maskSensitiveText(report.summary),
            discoveredHosts = report.discoveredHosts.map { h ->
                h.copy(
                    ip = maskPrivateIpv4(h.ip),
                    mac = if (h.mac.isNotBlank()) maskMacAddress(h.mac) else "",
                    hostname = maskSensitiveText(h.hostname)
                )
            },
            ports = report.ports.map { p ->
                p.copy(
                    hostIp = maskPrivateIpv4(p.hostIp),
                    banner = maskSensitiveText(p.banner)
                )
            },
            httpHeadersAudits = report.httpHeadersAudits.map { a ->
                a.copy(url = maskSensitiveText(a.url))
            },
            wifiFingerprint = report.wifiFingerprint?.let { w ->
                w.copy(
                    ssid = if (w.connected && w.ssid.isNotBlank()) "[REDACTED_SSID]" else w.ssid,
                    bssid = if (w.bssid.contains(":") || w.bssid.contains("-")) maskMacAddress(w.bssid) else w.bssid,
                    localIp = maskPrivateIpv4(w.localIp),
                    gatewayIp = maskPrivateIpv4(w.gatewayIp),
                    subnetMask = maskSensitiveText(w.subnetMask),
                    dnsServers = w.dnsServers.map { maskPrivateIpv4(it) }
                )
            },
            connectedDevices = report.connectedDevices.map { d ->
                d.copy(
                    ip = maskPrivateIpv4(d.ip),
                    mac = if (d.mac.isNotBlank()) maskMacAddress(d.mac) else "",
                    deviceName = maskSensitiveText(d.deviceName)
                )
            },
            upnpDevices = report.upnpDevices.map { u ->
                u.copy(
                    ip = maskPrivateIpv4(u.ip),
                    locationUrl = maskSensitiveText(u.locationUrl)
                )
            },
            mdnsServices = report.mdnsServices.map { m ->
                m.copy(
                    hostIp = maskPrivateIpv4(m.hostIp),
                    serviceName = maskSensitiveText(m.serviceName)
                )
            },
            routerAudit = report.routerAudit?.let { r ->
                r.copy(
                    gatewayIp = maskPrivateIpv4(r.gatewayIp),
                    credentialAuditAdvisory = maskSensitiveText(r.credentialAuditAdvisory)
                )
            },
            threatBreakdown = report.threatBreakdown.map { maskSensitiveText(it) },
            aiReport = report.aiReport?.let { maskSensitiveText(it) }
        )
    }

    fun escapeCsvCell(raw: String, quoteAlways: Boolean = false): String {
        val sanitized = if (raw.isNotEmpty() && raw.first() in charArrayOf('=', '+', '-', '@', '\t', '\r')) {
            "'$raw"
        } else {
            raw
        }
        val escaped = sanitized.replace("\"", "\"\"")
        val needsQuotes = quoteAlways ||
            escaped.contains(',') ||
            escaped.contains('"') ||
            escaped.contains('\n') ||
            escaped.contains('\r')
        return if (needsQuotes) "\"$escaped\"" else escaped
    }

    fun buildReportShareUrl(report: ScanReport, redactSensitive: Boolean = false): String {
        val effective = if (redactSensitive) redactReport(report) else report
        val safeTarget = effective.target.replace(Regex("[^a-zA-Z0-9.*_-]"), "_")
        val docRef = effective.cloudId ?: effective.localId
        val grade = ThreatScoreCalculator.securityGradeForScore(effective.threatScore)
        return "netguardpro://report/$docRef?target=$safeTarget&score=${effective.threatScore}&grade=$grade"
    }

    fun buildPlainTextReport(report: ScanReport, redactSensitive: Boolean = false): String {
        val effective = if (redactSensitive) redactReport(report) else report
        val grade = ThreatScoreCalculator.securityGradeForScore(effective.threatScore)
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            appendLine("====================================================")
            appendLine("            NETGUARD PRO SECURITY REPORT            ")
            appendLine("        made by makerprotocol-walid.benbouzid       ")
            appendLine("====================================================")
            if (redactSensitive) {
                appendLine("Privacy Mode:   REDACTED (LAN IPs, MACs, SSID masked)")
            }
            appendLine("Target:         ${effective.target} (${effective.resolvedTargetIp})")
            appendLine("Profile:        ${effective.profile.label}")
            appendLine("Timestamp:      ${sdf.format(Date(effective.timestampMillis))}")
            appendLine("Threat Score:   ${effective.threatScore}/100 [Grade $grade • ${effective.riskLevel.name}]")
            appendLine("OS Inference:   ${effective.osGuess}")
            appendLine("SMBv1 Exposed:  ${if (effective.smbV1Exposed) "YES (CRITICAL)" else "No"}")
            appendLine("Duration:       ${effective.durationMillis} ms")
            appendLine()
            appendLine("--- THREAT SCORE BREAKDOWN ---")
            if (effective.threatBreakdown.isEmpty()) appendLine("No threat points recorded.")
            effective.threatBreakdown.forEach { appendLine(" * $it") }
            appendLine()
            appendLine("--- OPEN PORTS (${effective.openPorts.size}) ---")
            effective.openPorts.forEach { p ->
                appendLine(" - ${p.port}/tcp [${p.service}] (${p.responseTimeMs}ms) ${p.banner}")
                p.cveMatches.forEach { c ->
                    appendLine("     ! ${c.cveId} (CVSS ${c.cvss}): ${c.description}")
                }
            }
            appendLine()
            if (effective.sslFindings.isNotEmpty()) {
                appendLine("--- SSL/TLS AUDIT ---")
                effective.sslFindings.forEach { s ->
                    appendLine(" - Port ${s.port}: Subject=${s.subject} | Expires=${s.validUntil} (${s.daysRemaining}d)")
                    appendLine("   Protocols=${s.supportedProtocols.joinToString()} | Weak=${s.weakProtocols.joinToString().ifBlank { "None" }}")
                }
                appendLine()
            }
            if (effective.httpHeadersAudits.isNotEmpty()) {
                appendLine("--- HTTP SECURITY HEADERS ---")
                effective.httpHeadersAudits.forEach { a ->
                    appendLine(" - ${a.url} (Header Score: ${a.score}/100)")
                    a.checks.forEach { ch ->
                        appendLine("   [${ch.status.name}] ${ch.headerName}: ${ch.value ?: "Missing"}")
                    }
                }
                appendLine()
            }
            if (!effective.aiReport.isNullOrBlank()) {
                appendLine("--- AI VULNERABILITY ANALYSIS ---")
                appendLine(effective.aiReport)
            }
        }
    }

    fun exportTextFile(context: Context, report: ScanReport, redactSensitive: Boolean = false): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val suffix = if (redactSensitive) "_redacted" else ""
        val file = File(dir, "NetGuardPro_${sanitizeFilename(report.target)}_${report.timestampMillis}$suffix.txt")
        file.writeText(buildPlainTextReport(report, redactSensitive))
        return file
    }

    fun exportJsonFile(context: Context, report: ScanReport, redactSensitive: Boolean = false): File {
        val effective = if (redactSensitive) redactReport(report) else report
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val suffix = if (redactSensitive) "_redacted" else ""
        val file = File(dir, "NetGuardPro_${sanitizeFilename(effective.target)}_${effective.timestampMillis}$suffix.json")
        file.writeText(ScanJsonSerializer.serializeFull(effective))
        return file
    }

    fun exportCsvFile(context: Context, report: ScanReport, redactSensitive: Boolean = false): File {
        val effective = if (redactSensitive) redactReport(report) else report
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val suffix = if (redactSensitive) "_redacted" else ""
        val file = File(dir, "NetGuardPro_${sanitizeFilename(effective.target)}_${effective.timestampMillis}_ports$suffix.csv")
        val csv = buildString {
            appendLine("host_ip,port,state,service,response_time_ms,cve_ids,banner")
            effective.ports.forEach { p ->
                val cves = p.cveMatches.joinToString("|") { it.cveId }
                append(escapeCsvCell(p.hostIp)).append(',')
                append(p.port).append(',')
                append(escapeCsvCell(p.state.name)).append(',')
                append(escapeCsvCell(p.service, quoteAlways = true)).append(',')
                append(p.responseTimeMs).append(',')
                append(escapeCsvCell(cves, quoteAlways = true)).append(',')
                appendLine(escapeCsvCell(p.banner, quoteAlways = true))
            }
        }
        file.writeText(csv)
        return file
    }

    fun exportPdfFile(context: Context, report: ScanReport, redactSensitive: Boolean = false): File {
        val effective = if (redactSensitive) redactReport(report) else report
        val grade = ThreatScoreCalculator.securityGradeForScore(effective.threatScore)
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val suffix = if (redactSensitive) "_redacted" else ""
        val file = File(dir, "NetGuardPro_${sanitizeFilename(effective.target)}_${effective.timestampMillis}$suffix.pdf")
        val pdf = PdfDocument()

        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f

        var pageNum = 1
        var page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
        var pageActive = true
        try {
            var canvas: Canvas = page.canvas

            val headerBgPaint = Paint().apply { color = Color.rgb(13, 17, 23) }
            val accentPaint = Paint().apply { color = Color.rgb(88, 166, 255) }
            val titlePaint = Paint().apply {
                color = Color.WHITE
                textSize = 20f
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            }
            val subtitlePaint = Paint().apply {
                color = Color.rgb(139, 148, 158)
                textSize = 10f
            }
            val sectionPaint = Paint().apply {
                color = Color.rgb(9, 105, 218)
                textSize = 13f
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            }
            val bodyPaint = Paint().apply {
                color = Color.rgb(31, 35, 40)
                textSize = 10f
            }
            val monoPaint = Paint().apply {
                color = Color.rgb(31, 35, 40)
                textSize = 9.5f
                typeface = Typeface.MONOSPACE
            }

            canvas.drawRect(0f, 0f, pageWidth.toFloat(), 110f, headerBgPaint)
            canvas.drawRect(0f, 106f, pageWidth.toFloat(), 110f, accentPaint)
            canvas.drawText("NetGuard Pro — Security Audit Report", margin, 46f, titlePaint)
            val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
            canvas.drawText(
                "Target: ${effective.target} (${effective.resolvedTargetIp})  |  ${sdf.format(Date(effective.timestampMillis))}",
                margin, 68f, subtitlePaint
            )
            val modeTag = if (redactSensitive) "  |  REDACTED" else ""
            canvas.drawText("made by makerprotocol-walid.benbouzid$modeTag", margin, 88f, subtitlePaint)

            val scoreColor = when {
                effective.threatScore <= 30 -> Color.rgb(46, 160, 67)
                effective.threatScore <= 60 -> Color.rgb(210, 153, 34)
                effective.threatScore <= 80 -> Color.rgb(219, 109, 40)
                else -> Color.rgb(248, 81, 73)
            }
            val gaugeBg = Paint().apply {
                color = Color.rgb(235, 240, 245)
                style = Paint.Style.STROKE
                strokeWidth = 8f
                isAntiAlias = true
            }
            val gaugeFg = Paint().apply {
                color = scoreColor
                style = Paint.Style.STROKE
                strokeWidth = 8f
                strokeCap = Paint.Cap.ROUND
                isAntiAlias = true
            }
            val rect = RectF(pageWidth - 110f, 20f, pageWidth - 38f, 92f)
            canvas.drawArc(rect, 0f, 360f, false, gaugeBg)
            canvas.drawArc(rect, -90f, (effective.threatScore / 100f) * 360f, false, gaugeFg)
            val scoreTextPaint = Paint().apply {
                color = Color.WHITE
                textSize = 18f
                textAlign = Paint.Align.CENTER
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            }
            canvas.drawText("${effective.threatScore}", rect.centerX(), rect.centerY() + 6f, scoreTextPaint)

            var y = 138f

            fun ensureSpace(needed: Float) {
                if (y + needed > pageHeight - 45f) {
                    pdf.finishPage(page)
                    pageActive = false
                    pageNum++
                    page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
                    pageActive = true
                    canvas = page.canvas
                    y = 50f
                }
            }

            fun drawWrappedLine(text: String, paint: Paint, indent: Float = 0f) {
                val maxChars = 84
                val chunks = text.chunked(maxChars)
                if (chunks.isEmpty()) {
                    y += 14f
                    return
                }
                for (chunk in chunks) {
                    ensureSpace(16f)
                    canvas.drawText(chunk, margin + indent, y, paint)
                    y += 14f
                }
            }

            canvas.drawText("1. Overview & Threat Summary", margin, y, sectionPaint)
            y += 18f
            drawWrappedLine(
                "Grade: $grade  |  Risk: ${effective.riskLevel.name} (${effective.threatScore}/100)  |  Profile: ${effective.profile.label}",
                bodyPaint
            )
            drawWrappedLine("OS Inference: ${effective.osGuess}  |  SMBv1 Exposed: ${if (effective.smbV1Exposed) "YES" else "No"}", bodyPaint)
            effective.threatBreakdown.forEach { drawWrappedLine("• $it", bodyPaint, 8f) }
            y += 10f

            ensureSpace(36f)
            canvas.drawText("2. Open Ports & Service Fingerprints (${effective.openPorts.size})", margin, y, sectionPaint)
            y += 18f
            if (effective.openPorts.isEmpty()) {
                drawWrappedLine("No open TCP ports detected in selected profile.", bodyPaint)
            } else {
                effective.openPorts.forEach { p ->
                    drawWrappedLine("${p.port}/tcp  ${p.service}  (${p.responseTimeMs}ms)  ${p.banner.take(45)}", monoPaint, 4f)
                    p.cveMatches.forEach { c ->
                        drawWrappedLine("  CVE: ${c.cveId} (CVSS ${c.cvss}) - ${c.description.take(70)}", bodyPaint, 12f)
                    }
                }
            }
            y += 10f

            if (effective.sslFindings.isNotEmpty()) {
                ensureSpace(36f)
                canvas.drawText("3. SSL/TLS Certificate & Protocol Audit", margin, y, sectionPaint)
                y += 18f
                effective.sslFindings.forEach { s ->
                    drawWrappedLine("Port ${s.port}: Subject=${s.subject.take(55)} | Expires ${s.validUntil} (${s.daysRemaining}d)", bodyPaint, 4f)
                    drawWrappedLine("Protocols=${s.supportedProtocols.joinToString()} | Weak=${s.weakProtocols.joinToString().ifBlank { "None" }}", monoPaint, 8f)
                }
                y += 10f
            }

            if (effective.httpHeadersAudits.isNotEmpty()) {
                ensureSpace(36f)
                canvas.drawText("4. HTTP Security Headers", margin, y, sectionPaint)
                y += 18f
                effective.httpHeadersAudits.forEach { a ->
                    drawWrappedLine("${a.url} — Score ${a.score}/100", bodyPaint, 4f)
                    a.checks.forEach { ch ->
                        drawWrappedLine("[${ch.status.name}] ${ch.headerName}: ${ch.value ?: "Missing"}", monoPaint, 8f)
                    }
                }
                y += 10f
            }

            if (!effective.aiReport.isNullOrBlank()) {
                ensureSpace(36f)
                canvas.drawText("5. NetGuard Pro AI Vulnerability Analyst", margin, y, sectionPaint)
                y += 18f
                effective.aiReport.lines().forEach { line ->
                    val clean = line.replace("**", "").replace("## ", "").replace("# ", "")
                    drawWrappedLine(clean, bodyPaint, 2f)
                }
            }

            pdf.finishPage(page)
            pageActive = false
            FileOutputStream(file).use { pdf.writeTo(it) }
            return file
        } finally {
            if (pageActive) {
                runCatching { pdf.finishPage(page) }
            }
            pdf.close()
        }
    }

    fun shareFile(context: Context, file: File, mimeType: String, chooserTitle: String): Boolean {
        return runCatching {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val chooser = Intent.createChooser(intent, chooserTitle).apply {
                if (context !is Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(chooser)
            true
        }.getOrDefault(false)
    }

    fun sharePlainText(context: Context, text: String, subject: String): Boolean {
        return runCatching {
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, subject)
                putExtra(Intent.EXTRA_TEXT, text)
            }
            val chooser = Intent.createChooser(intent, "Share Security Report").apply {
                if (context !is Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(chooser)
            true
        }.getOrDefault(false)
    }

    private fun sanitizeFilename(raw: String): String =
        raw.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "target" }.take(32)
}
