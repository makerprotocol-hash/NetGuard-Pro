package com.example.data.remote

import android.util.Log
import com.example.model.ScanJsonSerializer
import com.example.model.ScanReport
import com.google.firebase.Firebase
import com.google.firebase.ai.GenerativeModel
import com.google.firebase.ai.ai
import com.google.firebase.ai.type.QuotaExceededException
import com.google.firebase.ai.type.RequestTimeoutException
import com.google.firebase.ai.type.ServerException
import com.google.firebase.ai.type.ThinkingLevel
import com.google.firebase.ai.type.content
import com.google.firebase.ai.type.generationConfig
import com.google.firebase.ai.type.thinkingConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

sealed interface AiStreamChunk {
    data class Streaming(val accumulatedMarkdown: String) : AiStreamChunk
    data class Complete(val markdown: String) : AiStreamChunk
    data class Error(val message: String, val isAppCheckOrAuthFailure: Boolean = false) : AiStreamChunk
}

class GeminiAnalysisRepository(
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()
) {

    private fun createFirebaseModel(modelName: String, level: ThinkingLevel): GenerativeModel =
        Firebase.ai.generativeModel(
            modelName = modelName,
            generationConfig = generationConfig {
                thinkingConfig = thinkingConfig {
                    thinkingLevel = level
                }
            },
            systemInstruction = content {
                text(SYSTEM_PROMPT)
            }
        )

    private val primaryModel by lazy {
        // gemini-4-hydrogen defaults to HIGH and rejects MINIMAL with HTTP 400; LOW minimizes latency safely.
        createFirebaseModel(modelName = PRIMARY_FIREBASE_MODEL, level = ThinkingLevel.LOW)
    }

    private val fallbackModel by lazy {
        createFirebaseModel(modelName = FALLBACK_FIREBASE_MODEL, level = ThinkingLevel.MINIMAL)
    }

    fun streamVulnerabilityReport(
        report: ScanReport,
        angleInstruction: String? = null,
        userApiKey: String = "",
        preferredModel: String = "AUTO"
    ): Flow<AiStreamChunk> = flow {
        val cleanKey = userApiKey.trim()
        val scanJson = ScanJsonSerializer.toAiPromptJson(report)
        val prompt = buildString {
            append("Analyze the following network security scan telemetry JSON and produce the full vulnerability assessment report:\n\n")
            append(scanJson)
            if (!angleInstruction.isNullOrBlank()) {
                append("\n\nAdditional analysis focus: ")
                append(angleInstruction)
            }
        }

        if (cleanKey.isNotEmpty()) {
            streamWithPersonalGeminiKey(
                apiKey = cleanKey,
                preferredModel = preferredModel,
                prompt = prompt,
                emitChunk = { emit(it) }
            )
            return@flow
        }

        streamWithFirebaseAiLogic(
            prompt = prompt,
            emitChunk = { emit(it) }
        )
    }.flowOn(Dispatchers.IO)

    private suspend fun streamWithFirebaseAiLogic(
        prompt: String,
        emitChunk: suspend (AiStreamChunk) -> Unit
    ) {
        try {
            val fullText = runWithFirebaseFallback { model ->
                val accumulated = StringBuilder()
                model.generateContentStream(prompt).collect { chunk ->
                    val text = chunk.text
                    if (!text.isNullOrEmpty()) {
                        accumulated.append(text)
                        emitChunk(AiStreamChunk.Streaming(accumulated.toString()))
                    }
                }
                accumulated.toString()
            }
            if (fullText.isNotBlank()) {
                emitChunk(AiStreamChunk.Complete(fullText))
            } else {
                emitChunk(AiStreamChunk.Error("NetGuard Pro AI Vulnerability Analyst returned an empty report."))
            }
        } catch (e: TimeoutCancellationException) {
            Log.e(TAG, "AI vulnerability analysis timed out after fallback", e)
            emitChunk(
                AiStreamChunk.Error(
                    "AI vulnerability analysis timed out. Tap Retry or add your personal Gemini API key in Settings."
                )
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Firebase AI vulnerability analysis failed", e)
            val rawDetail = sanitizeApiKeyError(
                e.localizedMessage?.takeIf { it.isNotBlank() }
                    ?: e.cause?.localizedMessage?.takeIf { it.isNotBlank() }
                    ?: e::class.java.simpleName
            )
            val isAppCheckOrAuth = rawDetail.contains("403", ignoreCase = true) ||
                rawDetail.contains("AppCheck", ignoreCase = true) ||
                rawDetail.contains("App Check", ignoreCase = true) ||
                rawDetail.contains("attestation", ignoreCase = true) ||
                rawDetail.contains("permission", ignoreCase = true) ||
                rawDetail.contains("quota", ignoreCase = true) ||
                rawDetail.contains("429", ignoreCase = true)

            val diagnosticHint = when {
                isAppCheckOrAuth ->
                    "$rawDetail\n\nTip: If you installed this APK from GitHub or outside AI Studio, add your own free Google AI Studio Gemini API key in Settings to run AI analysis on your personal account."
                rawDetail.contains("Unable to resolve host", ignoreCase = true) ||
                    rawDetail.contains("network", ignoreCase = true) ->
                    "$rawDetail\n\nHint: An active internet connection is required for cloud AI vulnerability analysis."
                else -> rawDetail
            }
            emitChunk(AiStreamChunk.Error(diagnosticHint, isAppCheckOrAuthFailure = isAppCheckOrAuth))
        }
    }

    private suspend fun <T> runWithFirebaseFallback(
        block: suspend (GenerativeModel) -> T
    ): T {
        try {
            return withTimeout(PRIMARY_TIMEOUT_MS) { block(primaryModel) }
        } catch (e: TimeoutCancellationException) {
            currentCoroutineContext().ensureActive()
            Log.w(TAG, "Primary Firebase AI model timed out after ${PRIMARY_TIMEOUT_MS}ms; falling back", e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (!isTransientAiFailure(e)) {
                throw e
            }
            Log.w(TAG, "Primary Firebase AI model hit transient error; falling back", e)
        }
        return withTimeout(FALLBACK_TIMEOUT_MS) { block(fallbackModel) }
    }

    private fun isTransientAiFailure(e: Exception): Boolean {
        if (e is RequestTimeoutException || e is QuotaExceededException) {
            return true
        }
        if (e is ServerException) {
            val message = e.message.orEmpty().lowercase()
            if ("app check" in message || NON_TRANSIENT_HTTP_STATUS_REGEX.containsMatchIn(message)) {
                return false
            }
            return TRANSIENT_HTTP_STATUS_REGEX.containsMatchIn(message) ||
                TRANSIENT_SERVER_ERROR_PHRASES.any { phrase -> phrase in message }
        }
        return false
    }

    suspend fun verifyPersonalGeminiKey(
        apiKey: String,
        preferredModel: String = "AUTO"
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanKey = apiKey.trim()
        if (cleanKey.isBlank()) {
            return@withContext Result.failure(IllegalArgumentException("Enter a Gemini API key first."))
        }
        runCatching {
            val resolved = resolvePersonalModel(cleanKey, preferredModel)
                ?: error("No compatible Gemini text generation models are enabled on this API key.")
            resolved
        }.recoverCatching { err ->
            throw IOException(sanitizeApiKeyError(err.localizedMessage, cleanKey))
        }
    }

    private suspend fun streamWithPersonalGeminiKey(
        apiKey: String,
        preferredModel: String,
        prompt: String,
        emitChunk: suspend (AiStreamChunk) -> Unit
    ) {
        try {
            withTimeout(PERSONAL_KEY_TIMEOUT_MS) {
                val selectedModel = resolvePersonalModel(apiKey, preferredModel)
                    ?: throw IOException("No generateContent-capable Gemini models found for your API key.")

                val streamed = executePersonalSseStream(
                    apiKey = apiKey,
                    modelId = selectedModel,
                    prompt = prompt,
                    emitChunk = emitChunk
                )

                if (streamed.isNotBlank()) {
                    emitChunk(AiStreamChunk.Complete(streamed))
                } else {
                    val fallbackText = executePersonalUnaryGenerate(
                        apiKey = apiKey,
                        modelId = selectedModel,
                        prompt = prompt
                    )
                    if (fallbackText.isNotBlank()) {
                        emitChunk(AiStreamChunk.Complete(fallbackText))
                    } else {
                        emitChunk(AiStreamChunk.Error("Your personal Gemini model ($selectedModel) returned an empty response."))
                    }
                }
            }
        } catch (e: TimeoutCancellationException) {
            Log.e(TAG, "Personal Gemini API call timed out", e)
            emitChunk(
                AiStreamChunk.Error(
                    "Personal Gemini API request timed out after ${PERSONAL_KEY_TIMEOUT_MS / 1000}s. Tap Retry to try again."
                )
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Personal Gemini API request failed: ${e.javaClass.simpleName}")
            val safeMsg = sanitizeApiKeyError(
                e.localizedMessage ?: e.cause?.localizedMessage ?: "Personal Gemini request failed.",
                apiKey
            )
            emitChunk(AiStreamChunk.Error(safeMsg, isAppCheckOrAuthFailure = true))
        }
    }

    private fun resolvePersonalModel(apiKey: String, preferredModel: String): String? {
        val requested = preferredModel.trim().removePrefix("models/")
        val catalogReq = Request.Builder()
            .url("$GEMINI_API_BASE/models")
            .header("x-goog-api-key", apiKey)
            .header("Accept", "application/json")
            .get()
            .build()

        val catalogJson = httpClient.newCall(catalogReq).execute().use { resp ->
            val body = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException(extractGoogleApiError(resp.code, body, apiKey))
            }
            body
        }

        val chosen = pickBestGeminiModelFromCatalog(catalogJson, requested)
        if (chosen != null) return chosen

        return if (requested.isNotBlank() && !requested.equals("AUTO", ignoreCase = true)) {
            requested
        } else {
            null
        }
    }

    private suspend fun executePersonalSseStream(
        apiKey: String,
        modelId: String,
        prompt: String,
        emitChunk: suspend (AiStreamChunk) -> Unit
    ): String {
        val payload = buildGenerateRequestBody(prompt)
        val req = Request.Builder()
            .url("$GEMINI_API_BASE/models/$modelId:streamGenerateContent?alt=sse")
            .header("x-goog-api-key", apiKey)
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream")
            .post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()

        val accumulated = StringBuilder()
        httpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                val errBody = resp.body?.string().orEmpty()
                throw IOException(extractGoogleApiError(resp.code, errBody, apiKey))
            }
            val source = resp.body?.source() ?: return ""
            while (!source.exhausted()) {
                currentCoroutineContext().ensureActive()
                val line = source.readUtf8Line() ?: break
                if (line.startsWith("data:")) {
                    val data = line.removePrefix("data:").trim()
                    if (data.isBlank() || data == "[DONE]") continue
                    val delta = parseSseDataLineDelta(data)
                    if (delta.isNotEmpty()) {
                        accumulated.append(delta)
                        emitChunk(AiStreamChunk.Streaming(accumulated.toString()))
                    }
                }
            }
        }
        return accumulated.toString()
    }

    private fun executePersonalUnaryGenerate(
        apiKey: String,
        modelId: String,
        prompt: String
    ): String {
        val payload = buildGenerateRequestBody(prompt)
        val req = Request.Builder()
            .url("$GEMINI_API_BASE/models/$modelId:generateContent")
            .header("x-goog-api-key", apiKey)
            .header("Content-Type", "application/json")
            .post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()
        return httpClient.newCall(req).execute().use { resp ->
            val body = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException(extractGoogleApiError(resp.code, body, apiKey))
            }
            parseSseDataLineDelta(body)
        }
    }

    private fun buildGenerateRequestBody(prompt: String): String {
        val root = JSONObject().apply {
            put(
                "systemInstruction",
                JSONObject().put(
                    "parts",
                    JSONArray().put(JSONObject().put("text", SYSTEM_PROMPT))
                )
            )
            put(
                "contents",
                JSONArray().put(
                    JSONObject()
                        .put("role", "user")
                        .put(
                            "parts",
                            JSONArray().put(JSONObject().put("text", prompt))
                        )
                )
            )
            put(
                "generationConfig",
                JSONObject().put("temperature", 0.35)
            )
        }
        return root.toString()
    }

    private fun extractGoogleApiError(code: Int, body: String, apiKey: String): String {
        val parsedMsg = runCatching {
            JSONObject(body).optJSONObject("error")?.optString("message").orEmpty()
        }.getOrDefault("")
        val detail = sanitizeApiKeyError(parsedMsg.ifBlank { body.take(220) }, apiKey)
        return when (code) {
            400 -> "Personal Gemini API rejected request (HTTP 400): $detail"
            401, 403 -> "Your personal Gemini API key was rejected (HTTP $code). Verify or replace your key in Settings.\n\nDetail: $detail"
            404 -> "Selected Gemini model was not found on your API key (HTTP 404). Try switching Model to AUTO in Settings."
            429 -> "Your personal Gemini API quota/rate limit was exceeded (HTTP 429). Wait a moment or check your Google AI Studio quota."
            else -> "Personal Gemini API error (HTTP $code): $detail"
        }
    }

    companion object {
        private const val TAG = "GeminiAnalysisRepo"
        private const val PRIMARY_FIREBASE_MODEL = "gemini-4-hydrogen"
        private const val FALLBACK_FIREBASE_MODEL = "gemini-3.5-flash-lite"
        private const val PRIMARY_TIMEOUT_MS = 25_000L
        private const val FALLBACK_TIMEOUT_MS = 35_000L
        private const val PERSONAL_KEY_TIMEOUT_MS = 55_000L
        private const val GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        private val TRANSIENT_HTTP_STATUS_REGEX = Regex("\\b(?:429|503|504)\\b")
        private val NON_TRANSIENT_HTTP_STATUS_REGEX = Regex("\\b(?:400|401|403)\\b")
        private val VERSION_REGEX = Regex("gemini-(\\d+)(?:\\.(\\d+))?")
        private val TRANSIENT_SERVER_ERROR_PHRASES = listOf(
            "unavailable",
            "overloaded",
            "high demand",
            "resource exhausted",
            "resource_exhausted",
            "quota",
            "rate limit",
            "too many requests",
            "deadline exceeded"
        )

        fun sanitizeApiKeyError(raw: String?, apiKey: String = ""): String {
            var cleaned = raw.orEmpty().ifBlank { "AI request failed" }
            if (apiKey.isNotBlank()) {
                cleaned = cleaned.replace(apiKey, "[REDACTED_KEY]")
            }
            cleaned = cleaned
                .replace(Regex("AIza[0-9A-Za-z_\\-]{20,}"), "[REDACTED_KEY]")
                .replace(Regex("(?i)key=[^&\\s]+"), "key=REDACTED")
            return cleaned
        }

        fun parseSseDataLineDelta(jsonPayload: String): String {
            return runCatching {
                val obj = JSONObject(jsonPayload)
                val candidates = obj.optJSONArray("candidates") ?: return@runCatching ""
                val out = StringBuilder()
                for (cIdx in 0 until candidates.length()) {
                    val content = candidates.optJSONObject(cIdx)?.optJSONObject("content") ?: continue
                    val parts = content.optJSONArray("parts") ?: continue
                    for (pIdx in 0 until parts.length()) {
                        val partObj = parts.optJSONObject(pIdx) ?: continue
                        if (partObj.optBoolean("thought", false)) continue
                        val txt = partObj.optString("text", "")
                        if (txt.isNotEmpty()) out.append(txt)
                    }
                }
                out.toString()
            }.getOrDefault("")
        }

        fun pickBestGeminiModelFromCatalog(catalogJson: String, preferredModel: String = "AUTO"): String? {
            val modelsArr = runCatching {
                JSONObject(catalogJson).optJSONArray("models")
            }.getOrNull() ?: return null

            val eligible = mutableListOf<String>()
            for (i in 0 until modelsArr.length()) {
                val item = modelsArr.optJSONObject(i) ?: continue
                val rawName = item.optString("name", "").trim()
                val modelId = rawName.removePrefix("models/")
                if (modelId.isBlank()) continue

                val methods = item.optJSONArray("supportedGenerationMethods")
                val supportsGenerate = if (methods == null) {
                    false
                } else {
                    (0 until methods.length()).any { methods.optString(it) == "generateContent" }
                }
                if (!supportsGenerate) continue

                val lower = modelId.lowercase()
                if (!lower.startsWith("gemini")) continue
                if (listOf("embedding", "aqa", "imagen", "veo", "tts", "audio", "robotics", "computer-use", "image")
                        .any { it in lower }
                ) {
                    continue
                }
                eligible += modelId
            }

            if (eligible.isEmpty()) return null

            val cleanPreferred = preferredModel.trim().removePrefix("models/")
            if (cleanPreferred.isNotBlank() && !cleanPreferred.equals("AUTO", ignoreCase = true)) {
                eligible.firstOrNull { it.equals(cleanPreferred, ignoreCase = true) }?.let { return it }
            }

            return eligible.maxWithOrNull(
                compareBy<String>(
                    { modelGenerationRank(it) },
                    {
                        val lower = it.lowercase()
                        when {
                            "flash" in lower && "lite" !in lower -> 3
                            "flash-lite" in lower || "lite" in lower -> 2
                            "pro" in lower -> 1
                            else -> 0
                        }
                    },
                    { if ("latest" in it.lowercase() || "preview" !in it.lowercase() && "exp" !in it.lowercase()) 1 else 0 },
                    { if ("exp" in it.lowercase()) 0 else 1 }
                )
            )
        }

        private fun modelGenerationRank(modelId: String): Int {
            val match = VERSION_REGEX.find(modelId.lowercase()) ?: return 0
            val major = match.groupValues.getOrNull(1)?.toIntOrNull() ?: 0
            val minor = match.groupValues.getOrNull(2)?.toIntOrNull() ?: 0
            return major * 100 + minor
        }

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
