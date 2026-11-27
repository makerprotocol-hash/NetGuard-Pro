package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanDao {
    @Query("SELECT * FROM scan_results WHERE userId = :userId ORDER BY timestampMillis DESC")
    fun observeScansForUser(userId: String): Flow<List<LocalScanEntity>>

    @Query("SELECT * FROM scan_results WHERE id = :id LIMIT 1")
    suspend fun getScanById(id: String): LocalScanEntity?

    @Query("SELECT * FROM scan_results WHERE userId = :userId ORDER BY timestampMillis DESC LIMIT 1")
    suspend fun getLatestScanForUser(userId: String): LocalScanEntity?

    @Query("SELECT * FROM scan_results ORDER BY timestampMillis DESC LIMIT 1")
    suspend fun getLatestScan(): LocalScanEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertScan(scan: LocalScanEntity)

    @Query("UPDATE scan_results SET aiReport = :aiReport WHERE id = :id")
    suspend fun updateAiReport(id: String, aiReport: String)

    @Query("UPDATE scan_results SET userId = :newUserId WHERE userId = :oldUserId")
    suspend fun migrateUserScans(oldUserId: String, newUserId: String)

    @Query("DELETE FROM scan_results WHERE id = :id")
    suspend fun deleteScanById(id: String)
}

@Dao
interface CveDao {
    @Query("SELECT COUNT(*) FROM cve_database")
    suspend fun count(): Int

    @Query("SELECT * FROM cve_database ORDER BY cvss DESC")
    suspend fun getAllOnce(): List<CveEntity>

    @Query("SELECT * FROM cve_database WHERE port = :port OR LOWER(service) = LOWER(:service) ORDER BY cvss DESC")
    suspend fun findMatches(port: Int, service: String): List<CveEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(cves: List<CveEntity>)
}

@Dao
interface OuiDao {
    @Query("SELECT COUNT(*) FROM oui_database")
    suspend fun count(): Int

    @Query("SELECT COUNT(*) FROM oui_database")
    fun observeCount(): Flow<Int>

    @Query("SELECT * FROM oui_database WHERE prefix = :prefix LIMIT 1")
    suspend fun findByPrefix(prefix: String): OuiVendorEntity?

    @Query("SELECT * FROM oui_database")
    suspend fun getAllOnce(): List<OuiVendorEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: OuiVendorEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(entries: List<OuiVendorEntity>)
}
