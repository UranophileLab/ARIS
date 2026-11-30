/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner

import com.uranophilelabapps.aris.scanner.apk.ApkInspector
import com.uranophilelabapps.aris.scanner.libs.LibraryDetector
import com.uranophilelabapps.aris.scanner.manifest.ManifestFindingsEvaluator
import com.uranophilelabapps.aris.scanner.model.ManifestSummary
import com.uranophilelabapps.aris.scanner.model.RepoSummary
import com.uranophilelabapps.aris.scanner.model.RiskLevel
import com.uranophilelabapps.aris.scanner.model.ScanFinding
import com.uranophilelabapps.aris.scanner.model.ScanReport
import com.uranophilelabapps.aris.scanner.model.Severity
import com.uranophilelabapps.aris.scanner.model.TargetKind
import com.uranophilelabapps.aris.scanner.repo.GradleProjectInspector
import com.uranophilelabapps.aris.scanner.repo.ManifestXmlParser
import com.uranophilelabapps.aris.scanner.repo.SourceSecurityScanner
import com.uranophilelabapps.aris.scanner.target.ResolvedTarget
import com.uranophilelabapps.aris.scanner.target.TargetResolver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.time.Instant
import kotlin.io.path.extension
import kotlin.io.path.name
import kotlin.io.path.relativeTo

object ArisScanner {
    private val ignoredDirectories = setOf(".git", ".gradle", ".idea", "build", "node_modules")

    suspend fun scan(target: String): ScanReport = withContext(Dispatchers.IO) {
        val startedNanos = System.nanoTime()
        TargetResolver.resolve(target).use { resolved ->
            when (resolved.kind) {
                TargetKind.APK_FILE, TargetKind.APK_URL -> scanApkTarget(resolved, startedNanos)
                TargetKind.LOCAL_DIRECTORY, TargetKind.GIT_REPOSITORY -> scanRepoTarget(resolved, startedNanos)
            }
        }
    }

    private fun scanApkTarget(resolved: ResolvedTarget, startedNanos: Long): ScanReport {
        val inspection = ApkInspector.inspect(resolved.path)
        val sortedFindings = sortFindings(inspection.findings)
        val score = calculateRiskScore(sortedFindings)

        return ScanReport(
            target = resolved.displayTarget,
            targetKind = resolved.kind,
            scannedAtUtc = Instant.now().toString(),
            durationMs = (System.nanoTime() - startedNanos) / 1_000_000L,
            riskLevel = riskLevelFor(score, sortedFindings),
            riskScore = score,
            manifest = inspection.manifestSummary,
            apk = inspection.apkSummary,
            detectedLibraries = inspection.libraries.detectedLibraries,
            offendingLibraries = inspection.libraries.offendingLibraries,
            antiFeatures = inspection.libraries.antiFeatures,
            findings = sortedFindings
        )
    }

    private fun scanRepoTarget(resolved: ResolvedTarget, startedNanos: Long): ScanReport {
        val root = resolved.path
        val files = collectProjectFiles(root)
        val findings = mutableListOf<ScanFinding>()

        val gradleInfo = GradleProjectInspector.inspect(root, files)
        findings += gradleInfo.findings

        val libResult = LibraryDetector.detectFromDependencies(gradleInfo.dependencies)

        val manifestFiles = files.filter { it.name == "AndroidManifest.xml" }
        var primaryManifest: ManifestSummary? = null

        for (manifestPath in manifestFiles) {
            val rel = manifestPath.relativeTo(root).toString()
            runCatching {
                val parsed = ManifestXmlParser.parse(manifestPath)
                val enriched = parsed.copy(
                    packageName = parsed.packageName ?: gradleInfo.applicationId,
                    minSdk = parsed.minSdk ?: gradleInfo.minSdk,
                    targetSdk = parsed.targetSdk ?: gradleInfo.targetSdk
                )
                if (primaryManifest == null || rel.contains("src/main/AndroidManifest.xml")) {
                    primaryManifest = enriched
                }
                findings += ManifestFindingsEvaluator.evaluate(enriched, rel)
            }.onFailure { err ->
                findings += ScanFinding(
                    id = "MANIFEST_PARSE_ERROR",
                    title = "Failed to parse AndroidManifest.xml",
                    description = err.message ?: "XML parse error",
                    severity = Severity.LOW,
                    category = "Manifest",
                    location = rel
                )
            }
        }

        if (primaryManifest == null && gradleInfo.applicationId != null) {
            primaryManifest = ManifestSummary(
                packageName = gradleInfo.applicationId,
                minSdk = gradleInfo.minSdk,
                targetSdk = gradleInfo.targetSdk
            )
        }

        findings += SourceSecurityScanner.scan(root, files)

        val apkFiles = files.filter { it.extension.equals("apk", ignoreCase = true) }
        val embeddedReports = mutableListOf<ScanReport>()
        for (apkPath in apkFiles.take(5)) {
            val relApk = apkPath.relativeTo(root).toString()
            val apkStart = System.nanoTime()
            runCatching {
                val apkInspection = ApkInspector.inspect(apkPath)
                val apkFindings = sortFindings(apkInspection.findings)
                val apkScore = calculateRiskScore(apkFindings)
                embeddedReports += ScanReport(
                    target = relApk,
                    targetKind = TargetKind.APK_FILE,
                    scannedAtUtc = Instant.now().toString(),
                    durationMs = (System.nanoTime() - apkStart) / 1_000_000L,
                    riskLevel = riskLevelFor(apkScore, apkFindings),
                    riskScore = apkScore,
                    manifest = apkInspection.manifestSummary,
                    apk = apkInspection.apkSummary,
                    detectedLibraries = apkInspection.libraries.detectedLibraries,
                    offendingLibraries = apkInspection.libraries.offendingLibraries,
                    antiFeatures = apkInspection.libraries.antiFeatures,
                    findings = apkFindings
                )
            }
        }

        val sortedFindings = sortFindings(findings)
        val totalScore = calculateRiskScore(sortedFindings) + embeddedReports.sumOf { it.riskScore / 2 }
        val repoSummary = RepoSummary(
            remoteUrl = if (resolved.kind == TargetKind.GIT_REPOSITORY) resolved.displayTarget else null,
            branch = resolved.branch,
            commitHash = resolved.commitHash,
            fileCount = files.size,
            gradleModules = gradleInfo.modules,
            dependencies = gradleInfo.dependencies,
            manifestPaths = manifestFiles.map { it.relativeTo(root).toString() },
            discoveredApks = apkFiles.map { it.relativeTo(root).toString() }
        )

        return ScanReport(
            target = resolved.displayTarget,
            targetKind = resolved.kind,
            scannedAtUtc = Instant.now().toString(),
            durationMs = (System.nanoTime() - startedNanos) / 1_000_000L,
            riskLevel = riskLevelFor(totalScore, sortedFindings + embeddedReports.flatMap { it.findings }),
            riskScore = totalScore,
            manifest = primaryManifest,
            repository = repoSummary,
            detectedLibraries = libResult.detectedLibraries,
            offendingLibraries = libResult.offendingLibraries,
            antiFeatures = libResult.antiFeatures,
            embeddedApkReports = embeddedReports,
            findings = sortedFindings
        )
    }

    private fun collectProjectFiles(root: Path): List<Path> {
        val collected = mutableListOf<Path>()
        Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (dir != root && dir.name in ignoredDirectories) {
                    return FileVisitResult.SKIP_SUBTREE
                }
                return FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (attrs.isRegularFile) {
                    collected.add(file)
                }
                return FileVisitResult.CONTINUE
            }
        })
        return collected
    }

    private fun sortFindings(findings: List<ScanFinding>): List<ScanFinding> =
        findings.sortedWith(compareBy<ScanFinding> { it.severity.ordinal }.thenBy { it.id }.thenBy { it.location })

    private fun calculateRiskScore(findings: List<ScanFinding>): Int =
        findings.sumOf { it.severity.weight }.coerceAtMost(100)

    private fun riskLevelFor(score: Int, findings: List<ScanFinding>): RiskLevel {
        val hasCritical = findings.any { it.severity == Severity.CRITICAL }
        val hasHigh = findings.any { it.severity == Severity.HIGH }
        return when {
            hasCritical || score >= 60 -> RiskLevel.CRITICAL
            hasHigh || score >= 30 -> RiskLevel.HIGH
            score >= 12 -> RiskLevel.MEDIUM
            score > 0 -> RiskLevel.LOW
            else -> RiskLevel.MINIMAL
        }
    }
}
