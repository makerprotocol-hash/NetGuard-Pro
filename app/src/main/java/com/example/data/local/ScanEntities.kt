package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_results")
data class LocalScanEntity(
    @PrimaryKey val id: String,
    val userId: String,
    val target: String,
    val profile: String,
    val timestampMillis: Long,
    val threatScore: Int,
    val riskLevel: String,
    val openPortsCount: Int,
    val rawJson: String,
    val aiReport: String? = null
)

@Entity(tableName = "cve_database")
data class CveEntity(
    @PrimaryKey val cveId: String,
    val service: String,
    val port: Int,
    val cvss: Double,
    val description: String,
    val affected: String,
    val patchUrl: String
)

@Entity(tableName = "oui_database")
data class OuiVendorEntity(
    @PrimaryKey val prefix: String,
    val vendor: String,
    val country: String = "",
    val source: String = "IEEE_LOCAL",
    val updatedAtMillis: Long = 0L
)
