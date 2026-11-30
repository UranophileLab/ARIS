/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.model

import kotlinx.serialization.Serializable

@Serializable
enum class TargetKind {
    GIT_REPOSITORY,
    LOCAL_DIRECTORY,
    APK_FILE,
    APK_URL
}

@Serializable
enum class Severity(val weight: Int) {
    CRITICAL(30),
    HIGH(15),
    MEDIUM(7),
    LOW(2),
    INFO(0)
}

@Serializable
enum class RiskLevel {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    MINIMAL
}

@Serializable
data class ScanFinding(
    val id: String,
    val title: String,
    val description: String,
    val severity: Severity,
    val category: String,
    val location: String? = null,
    val remediation: String? = null
)

@Serializable
data class ExportedComponent(
    val type: String,
    val name: String,
    val permission: String? = null,
    val hasIntentFilter: Boolean = false
)

@Serializable
data class PermissionDetail(
    val name: String,
    val shortName: String,
    val protectionLevel: String,
    val category: String,
    val description: String
)

@Serializable
data class ManifestSummary(
    val appName: String? = null,
    val packageName: String? = null,
    val versionCode: String? = null,
    val versionName: String? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val permissions: List<String> = emptyList(),
    val dangerousPermissions: List<String> = emptyList(),
    val permissionDetails: List<PermissionDetail> = emptyList(),
    val dangerousPermissionDetails: List<PermissionDetail> = emptyList(),
    val dangerousFlags: List<String> = emptyList(),
    val dangerousIntentFilters: List<String> = emptyList(),
    val debuggable: Boolean? = null,
    val allowBackup: Boolean? = null,
    val usesCleartextTraffic: Boolean? = null,
    val testOnly: Boolean? = null,
    val requestLegacyExternalStorage: Boolean? = null,
    val networkSecurityConfig: String? = null,
    val exportedComponents: List<ExportedComponent> = emptyList()
)

@Serializable
data class CertificateInfo(
    val keyAlgorithm: String,
    val subject: String,
    val issuer: String,
    val notBeforeIso: String,
    val notAfterIso: String,
    val sha256: String,
    val publicKeyAlgorithm: String,
    val publicKeySizeBits: Int? = null
)

@Serializable
data class SignatureVerification(
    val verified: Boolean,
    val v1Verified: Boolean = false,
    val v2Verified: Boolean = false,
    val v3Verified: Boolean = false,
    val v4Verified: Boolean = false,
    val certificates: List<CertificateInfo> = emptyList(),
    val errors: List<String> = emptyList(),
    val warnings: List<String> = emptyList()
)

@Serializable
data class DetectedLibrary(
    val name: String,
    val category: String,
    val version: String? = null,
    val packagePrefix: String? = null,
    val source: String? = null,
    val offendingReason: String? = null
)

@Serializable
data class ApkSummary(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val dexCount: Int,
    val nativeAbis: List<String> = emptyList(),
    val signatureSchemes: List<String> = emptyList(),
    val signatureFiles: List<String> = emptyList(),
    val certificateSha256: List<String> = emptyList(),
    val signatureVerification: SignatureVerification? = null,
    val entryCount: Int
)

@Serializable
data class RepoSummary(
    val remoteUrl: String? = null,
    val branch: String? = null,
    val commitHash: String? = null,
    val fileCount: Int,
    val gradleModules: List<String> = emptyList(),
    val dependencies: List<String> = emptyList(),
    val manifestPaths: List<String> = emptyList(),
    val discoveredApks: List<String> = emptyList()
)

@Serializable
data class ScanReport(
    val target: String,
    val targetKind: TargetKind,
    val scannedAtUtc: String,
    val durationMs: Long,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val manifest: ManifestSummary? = null,
    val apk: ApkSummary? = null,
    val repository: RepoSummary? = null,
    val detectedLibraries: List<DetectedLibrary> = emptyList(),
    val offendingLibraries: List<DetectedLibrary> = emptyList(),
    val antiFeatures: List<String> = emptyList(),
    val embeddedApkReports: List<ScanReport> = emptyList(),
    val findings: List<ScanFinding> = emptyList()
)
