package com.example.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily

@Composable
fun MarkdownViewer(
    markdown: String,
    isStreaming: Boolean = false,
    modifier: Modifier = Modifier
) {
    val lines = markdown.lines()
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        lines.forEach { rawLine ->
            val line = rawLine.trimEnd()
            when {
                line.startsWith("## ") -> {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = line.removePrefix("## ").trim(),
                        style = MaterialTheme.typography.titleLarge,
                        color = ElectricCyan,
                        fontWeight = FontWeight.Bold
                    )
                }
                line.startsWith("### ") -> {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = line.removePrefix("### ").trim(),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                line.startsWith("# ") -> {
                    Text(
                        text = line.removePrefix("# ").trim(),
                        style = MaterialTheme.typography.headlineSmall,
                        color = ElectricCyan,
                        fontWeight = FontWeight.Bold
                    )
                }
                line.startsWith("- ") || line.startsWith("* ") -> {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 6.dp)
                    ) {
                        Text(
                            text = "•  ",
                            style = MaterialTheme.typography.bodyMedium,
                            color = ElectricCyan,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = formatInlineMarkdown(line.drop(2).trim()),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
                line.startsWith("```") -> {
                    // Skip fence delimiter lines cleanly
                }
                line.isBlank() -> {
                    Spacer(Modifier.height(2.dp))
                }
                else -> {
                    Text(
                        text = formatInlineMarkdown(line),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }
        if (isStreaming) {
            Text(
                text = "▍ Analyzing...",
                style = MaterialTheme.typography.labelMedium,
                color = ElectricCyan,
                modifier = Modifier
                    .background(ElectricCyan.copy(alpha = 0.1f), RoundedCornerShape(6.dp))
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            )
        }
    }
}

@Composable
private fun formatInlineMarkdown(input: String): AnnotatedString {
    return buildAnnotatedString {
        var idx = 0
        while (idx < input.length) {
            val boldStart = input.indexOf("**", idx)
            val codeStart = input.indexOf('`', idx)
            val nextSpecial = listOf(boldStart, codeStart).filter { it >= 0 }.minOrNull()

            if (nextSpecial == null) {
                append(input.substring(idx))
                break
            }
            if (nextSpecial > idx) {
                append(input.substring(idx, nextSpecial))
            }

            if (nextSpecial == boldStart) {
                val end = input.indexOf("**", boldStart + 2)
                if (end > boldStart) {
                    withStyle(SpanStyle(fontWeight = FontWeight.Bold)) {
                        append(input.substring(boldStart + 2, end))
                    }
                    idx = end + 2
                } else {
                    append("**")
                    idx = boldStart + 2
                }
            } else {
                val end = input.indexOf('`', codeStart + 1)
                if (end > codeStart) {
                    withStyle(
                        SpanStyle(
                            fontFamily = JetBrainsMonoFontFamily,
                            color = ElectricCyan,
                            fontWeight = FontWeight.Medium
                        )
                    ) {
                        append(input.substring(codeStart + 1, end))
                    }
                    idx = end + 1
                } else {
                    append('`')
                    idx = codeStart + 1
                }
            }
        }
    }
}
