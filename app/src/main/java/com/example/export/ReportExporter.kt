package com.example.export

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
import com.example.model.PortState
import com.example.model.ScanJsonSerializer
import com.example.model.ScanReport
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportExporter {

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

    fun buildReportShareUrl(report: ScanReport): String {
        val safeTarget = report.target.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val docRef = report.cloudId ?: report.localId
        return "https://gen-lang-client-0598911258.web.app/reports/$docRef?target=$safeTarget&score=${report.threatScore}"
    }

    fun buildPlainTextReport(report: ScanReport): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            appendLine("====================================================")
            appendLine("            NETGUARD PRO SECURITY REPORT            ")
            appendLine("        made by makerprotocol-walid.benbouzid       ")
            appendLine("====================================================")
            appendLine("Target:         ${report.target} (${report.resolvedTargetIp})")
            appendLine("Profile:        ${report.profile.label}")
            appendLine("Timestamp:      ${sdf.format(Date(report.timestampMillis))}")
            appendLine("Threat Score:   ${report.threatScore}/100 [${report.riskLevel.name}]")
            appendLine("OS Inference:   ${report.osGuess}")
            appendLine("SMBv1 Exposed:  ${if (report.smbV1Exposed) "YES (CRITICAL)" else "No"}")
            appendLine("Duration:       ${report.durationMillis} ms")
            appendLine()
            appendLine("--- THREAT SCORE BREAKDOWN ---")
            if (report.threatBreakdown.isEmpty()) appendLine("No threat points recorded.")
            report.threatBreakdown.forEach { appendLine(" * $it") }
            appendLine()
            appendLine("--- OPEN PORTS (${report.openPorts.size}) ---")
            report.openPorts.forEach { p ->
                appendLine(" - ${p.port}/tcp [${p.service}] (${p.responseTimeMs}ms) ${p.banner}")
                p.cveMatches.forEach { c ->
                    appendLine("     ! ${c.cveId} (CVSS ${c.cvss}): ${c.description}")
                }
            }
            appendLine()
            if (report.sslFindings.isNotEmpty()) {
                appendLine("--- SSL/TLS AUDIT ---")
                report.sslFindings.forEach { s ->
                    appendLine(" - Port ${s.port}: Subject=${s.subject} | Expires=${s.validUntil} (${s.daysRemaining}d)")
                    appendLine("   Protocols=${s.supportedProtocols.joinToString()} | Weak=${s.weakProtocols.joinToString().ifBlank { "None" }}")
                }
                appendLine()
            }
            if (report.httpHeadersAudits.isNotEmpty()) {
                appendLine("--- HTTP SECURITY HEADERS ---")
                report.httpHeadersAudits.forEach { a ->
                    appendLine(" - ${a.url} (Header Score: ${a.score}/100)")
                    a.checks.forEach { ch ->
                        appendLine("   [${ch.status.name}] ${ch.headerName}: ${ch.value ?: "Missing"}")
                    }
                }
                appendLine()
            }
            if (!report.aiReport.isNullOrBlank()) {
                appendLine("--- AI VULNERABILITY ANALYSIS ---")
                appendLine(report.aiReport)
            }
        }
    }

    fun exportTextFile(context: Context, report: ScanReport): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val file = File(dir, "NetGuardPro_${sanitizeFilename(report.target)}_${report.timestampMillis}.txt")
        file.writeText(buildPlainTextReport(report))
        return file
    }

    fun exportJsonFile(context: Context, report: ScanReport): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val file = File(dir, "NetGuardPro_${sanitizeFilename(report.target)}_${report.timestampMillis}.json")
        file.writeText(ScanJsonSerializer.serializeFull(report))
        return file
    }

    fun exportCsvFile(context: Context, report: ScanReport): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val file = File(dir, "NetGuardPro_${sanitizeFilename(report.target)}_${report.timestampMillis}_ports.csv")
        val csv = buildString {
            appendLine("host_ip,port,state,service,response_time_ms,cve_ids,banner")
            report.ports.forEach { p ->
                val cves = p.cveMatches.joinToString("|") { it.cveId }
                val safeBanner = p.banner.replace("\"", "\"\"")
                appendLine("${p.hostIp},${p.port},${p.state.name},\"${p.service}\",${p.responseTimeMs},\"$cves\",\"$safeBanner\"")
            }
        }
        file.writeText(csv)
        return file
    }

    fun exportPdfFile(context: Context, report: ScanReport): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val file = File(dir, "NetGuardPro_${sanitizeFilename(report.target)}_${report.timestampMillis}.pdf")
        val pdf = PdfDocument()

        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f

        var pageNum = 1
        var page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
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

        // Branded dark header banner
        canvas.drawRect(0f, 0f, pageWidth.toFloat(), 110f, headerBgPaint)
        canvas.drawRect(0f, 106f, pageWidth.toFloat(), 110f, accentPaint)
        canvas.drawText("NetGuard Pro — Security Audit Report", margin, 46f, titlePaint)
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        canvas.drawText(
            "Target: ${report.target} (${report.resolvedTargetIp})  |  ${sdf.format(Date(report.timestampMillis))}",
            margin, 68f, subtitlePaint
        )
        canvas.drawText("made by makerprotocol-walid.benbouzid", margin, 88f, subtitlePaint)

        // Threat Score Gauge Box
        val scoreColor = when {
            report.threatScore <= 30 -> Color.rgb(46, 160, 67)
            report.threatScore <= 60 -> Color.rgb(210, 153, 34)
            report.threatScore <= 80 -> Color.rgb(219, 109, 40)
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
        canvas.drawArc(rect, -90f, (report.threatScore / 100f) * 360f, false, gaugeFg)
        val scoreTextPaint = Paint().apply {
            color = Color.WHITE
            textSize = 18f
            textAlign = Paint.Align.CENTER
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        canvas.drawText("${report.threatScore}", rect.centerX(), rect.centerY() + 6f, scoreTextPaint)

        var y = 138f

        fun ensureSpace(needed: Float) {
            if (y + needed > pageHeight - 45f) {
                pdf.finishPage(page)
                pageNum++
                page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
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

        // Overview Section
        canvas.drawText("1. Overview & Threat Summary", margin, y, sectionPaint)
        y += 18f
        drawWrappedLine("Risk Level: ${report.riskLevel.name} (${report.threatScore}/100)  |  Profile: ${report.profile.label}", bodyPaint)
        drawWrappedLine("OS Inference: ${report.osGuess}  |  SMBv1 Exposed: ${if (report.smbV1Exposed) "YES" else "No"}", bodyPaint)
        report.threatBreakdown.forEach { drawWrappedLine("• $it", bodyPaint, 8f) }
        y += 10f

        // Open Ports Table
        ensureSpace(36f)
        canvas.drawText("2. Open Ports & Service Fingerprints (${report.openPorts.size})", margin, y, sectionPaint)
        y += 18f
        if (report.openPorts.isEmpty()) {
            drawWrappedLine("No open TCP ports detected in selected profile.", bodyPaint)
        } else {
            report.openPorts.forEach { p ->
                drawWrappedLine("${p.port}/tcp  ${p.service}  (${p.responseTimeMs}ms)  ${p.banner.take(45)}", monoPaint, 4f)
                p.cveMatches.forEach { c ->
                    drawWrappedLine("  CVE: ${c.cveId} (CVSS ${c.cvss}) - ${c.description.take(70)}", bodyPaint, 12f)
                }
            }
        }
        y += 10f

        // SSL/TLS
        if (report.sslFindings.isNotEmpty()) {
            ensureSpace(36f)
            canvas.drawText("3. SSL/TLS Certificate & Protocol Audit", margin, y, sectionPaint)
            y += 18f
            report.sslFindings.forEach { s ->
                drawWrappedLine("Port ${s.port}: Subject=${s.subject.take(55)} | Expires ${s.validUntil} (${s.daysRemaining}d)", bodyPaint, 4f)
                drawWrappedLine("Protocols=${s.supportedProtocols.joinToString()} | Weak=${s.weakProtocols.joinToString().ifBlank { "None" }}", monoPaint, 8f)
            }
            y += 10f
        }

        // HTTP Headers
        if (report.httpHeadersAudits.isNotEmpty()) {
            ensureSpace(36f)
            canvas.drawText("4. HTTP Security Headers", margin, y, sectionPaint)
            y += 18f
            report.httpHeadersAudits.forEach { a ->
                drawWrappedLine("${a.url} — Score ${a.score}/100", bodyPaint, 4f)
                a.checks.forEach { ch ->
                    drawWrappedLine("[${ch.status.name}] ${ch.headerName}: ${ch.value ?: "Missing"}", monoPaint, 8f)
                }
            }
            y += 10f
        }

        // AI Report
        if (!report.aiReport.isNullOrBlank()) {
            ensureSpace(36f)
            canvas.drawText("5. NetGuard Pro AI Vulnerability Analyst", margin, y, sectionPaint)
            y += 18f
            report.aiReport.lines().forEach { line ->
                val clean = line.replace("**", "").replace("## ", "").replace("# ", "")
                drawWrappedLine(clean, bodyPaint, 2f)
            }
        }

        pdf.finishPage(page)
        FileOutputStream(file).use { pdf.writeTo(it) }
        pdf.close()
        return file
    }

    fun shareFile(context: Context, file: File, mimeType: String, chooserTitle: String) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, chooserTitle))
    }

    fun sharePlainText(context: Context, text: String, subject: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(intent, "Share Security Report"))
    }

    private fun sanitizeFilename(raw: String): String =
        raw.replace(Regex("[^a-zA-Z0-9._-]"), "_").take(32)
}
