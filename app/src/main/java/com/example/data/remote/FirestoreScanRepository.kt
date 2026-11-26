package com.example.data.remote

import android.content.Context
import com.example.R
import com.example.model.FirestoreScanRecord
import com.example.model.ScanJsonSerializer
import com.example.model.ScanReport
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.Query
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await

class FirestoreScanRepository(
    private val db: FirebaseFirestore,
    private val auth: FirebaseAuth = Firebase.auth
) {
    constructor(context: Context) : this(
        FirebaseFirestore.getInstance(
            context.applicationContext.getString(R.string.firestore_database_id)
        )
    )

    private fun requireUserId(): String {
        return auth.currentUser?.uid
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
    }

    fun observeScans(userId: String): Flow<List<FirestoreScanRecord>> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Signed-in user mismatch" }
        val path = "users/$uid/scans"
        emitAll(
            db.collection("users").document(uid).collection("scans")
                .orderBy("createdAt", Query.Direction.DESCENDING)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(
                        FirestoreScanRecord::class.java,
                        DocumentSnapshot.ServerTimestampBehavior.ESTIMATE
                    )
                }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val exceptionToLog = firestoreError ?: (error as? Exception)
                    if (exceptionToLog != null && auth.currentUser?.uid == uid) {
                        handleFirestoreError(exceptionToLog, OperationType.LIST, path)
                    }
                    throw error
                }
        )
    }

    suspend fun saveScan(report: ScanReport, docId: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans/$docId"
        return try {
            val uid = requireUserId()
            require(docId.matches(Regex("^[a-zA-Z0-9_\\-]+$")) && docId.length <= 128) {
                "Invalid scan document ID"
            }
            val docRef = db.collection("users").document(uid).collection("scans").document(docId)
            docPath = docRef.path
            val rawJson = ScanJsonSerializer.serializeFull(report)
            val record = FirestoreScanRecord(
                userId = uid,
                target = report.target,
                profile = report.profile.label,
                threatScore = report.threatScore.toLong(),
                riskLevel = report.riskLevel.name,
                openPortsCount = report.openPorts.size.toLong(),
                cveCount = report.allCves.size.toLong(),
                osGuess = report.osGuess,
                summary = report.summary,
                rawJson = rawJson,
                aiReport = report.aiReport
            )
            docRef.set(record.toCreatePayload(uid)).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun updateAiReport(docId: String, aiReport: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans/$docId"
        return try {
            val uid = requireUserId()
            require(docId.matches(Regex("^[a-zA-Z0-9_\\-]+$")) && docId.length <= 128) {
                "Invalid scan document ID"
            }
            val docRef = db.collection("users").document(uid).collection("scans").document(docId)
            docPath = docRef.path
            docRef.update(
                mapOf(
                    "aiReport" to aiReport.take(115000),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteScan(docId: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans/$docId"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid).collection("scans").document(docId)
            docPath = docRef.path
            docRef.delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, docPath)
            Result.failure(e)
        }
    }
}
