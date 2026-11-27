package com.example.data.remote

import android.util.Log
import com.example.model.ScanJsonSerializer
import com.example.model.ScanReport
import com.google.firebase.Firebase
import com.google.firebase.ai.ai
import com.google.firebase.ai.type.content
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withTimeout

sealed interface AiStreamChunk {
    data class Streaming(val accumulatedMarkdown: String) : AiStreamChunk
    data class Complete(val markdown: String) : AiStreamChunk
    data class Error(val message: String) : AiStreamChunk
}

class GeminiAnalysisRepository {

    private val model by lazy {
        Firebase.ai.generativeModel(
            modelName = "gemini-3.8-flash",
            systemInstruction = content {
                text(SYSTEM_PROMPT)
            }
        )
    }

    fun streamVulnerabilityReport(
        report: ScanReport,
        angleInstruction: String? = null
    ): Flow<AiStreamChunk> = flow {
        val accumulated = StringBuilder()
        try {
            val scanJson = ScanJsonSerializer.toAiPromptJson(report)
            val prompt = buildString {
                append("Analyze the following network security scan telemetry JSON and produce the full vulnerability assessment report:\n\n")
                append(scanJson)
                if (!angleInstruction.isNullOrBlank()) {
                    append("\n\nAdditional analysis focus: ")
                    append(angleInstruction)
                }
            }

            withTimeout(60_000L) {
                model.generateContentStream(prompt).collect { chunk ->
                    val text = chunk.text.orEmpty()
                    if (text.isNotEmpty()) {
                        accumulated.append(text)
                        emit(AiStreamChunk.Streaming(accumulated.toString()))
                    }
                }
            }
            if (accumulated.isNotBlank()) {
                emit(AiStreamChunk.Complete(accumulated.toString()))
            } else {
                emit(AiStreamChunk.Error("NetGuard Pro AI Vulnerability Analyst returned an empty report."))
            }
        } catch (e: TimeoutCancellationException) {
            Log.e(TAG, "AI vulnerability analysis timed out", e)
            emit(AiStreamChunk.Error("AI vulnerability analysis timed out after 60 seconds. Tap Retry to try again."))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "AI vulnerability analysis failed", e)
            val rawDetail = e.localizedMessage?.takeIf { it.isNotBlank() }
                ?: e.cause?.localizedMessage?.takeIf { it.isNotBlank() }
                ?: e::class.java.simpleName
            val diagnosticHint = when {
                rawDetail.contains("403", ignoreCase = true) ||
                    rawDetail.contains("AppCheck", ignoreCase = true) ||
                    rawDetail.contains("attestation", ignoreCase = true) ->
                    "$rawDetail\n\nHint: Verify internet connectivity and Firebase App Check attestation (debug builds require an authorized debug token; release builds use reCAPTCHA)."
                rawDetail.contains("Unable to resolve host", ignoreCase = true) ||
                    rawDetail.contains("network", ignoreCase = true) ->
                    "$rawDetail\n\nHint: An active internet connection is required for cloud AI vulnerability analysis."
                else -> rawDetail
            }
            emit(AiStreamChunk.Error(diagnosticHint))
        }
    }

    private companion object {
        const val TAG = "GeminiAnalysisRepo"
        const val SYSTEM_PROMPT = """You are a senior cybersecurity analyst with 15+ years of experience in network security, penetration testing, and threat intelligence. Analyze the provided network scan results JSON. Your response MUST be in markdown format with these sections:
## Executive Summary
(3-4 sentences, plain language for non-technical stakeholders)
## Overall Risk Assessment
Score: X/10. Justification in 2 sentences.
## Critical Findings (CVSS >= 9.0 or immediate exploit risk)
(Numbered list, each with: finding, impact, exploitability, remediation. If none exist, state "None observed in current telemetry.")
## High Findings (CVSS 7.0-8.9)
(Same format)
## Medium Findings (CVSS 4.0-6.9)
(Same format)
## Low Findings (CVSS < 4.0)
(Same format)
## Attack Surface Summary
(What an attacker could realistically do with these findings, in 3-5 bullet points)
## Prioritized Remediation Plan
(Ordered list, most urgent first, with estimated effort: Low/Medium/High)
Be specific, technical, and actionable. Reference CVE IDs where applicable. Do NOT be generic."""
    }
}
