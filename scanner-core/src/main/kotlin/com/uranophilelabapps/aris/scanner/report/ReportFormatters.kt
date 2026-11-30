/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.report

import com.uranophilelabapps.aris.scanner.manifest.PermissionCatalog
import com.uranophilelabapps.aris.scanner.model.DetectedLibrary
import com.uranophilelabapps.aris.scanner.model.PermissionDetail
import com.uranophilelabapps.aris.scanner.model.ScanReport

object MarkdownReportFormatter {
    fun format(report: ScanReport): String = buildString {
        val m = report.manifest
        val apk = report.apk

        appendLine("## App Information")
        appendLine()
        appendLine("- **App Name**: ${m?.appName ?: "Unknown"}")
        appendLine("- **App ID (Package)**: `${m?.packageName ?: "unknown"}`")
        val versionLine = when {
            m?.versionName != null && m.versionCode != null -> "${m.versionName} (Code: ${m.versionCode})"
            m?.versionName != null -> m.versionName
            m?.versionCode != null -> "Code: ${m.versionCode}"
            else -> "Unknown"
        }
        appendLine("- **Version**: $versionLine")
        appendLine("- **Target SDK**: ${m?.targetSdk ?: "?"} | **Min SDK**: ${m?.minSdk ?: "?"}")
        apk?.let { appendLine("- **File SHA-256**: `${it.sha256}`") }
        appendLine("- **Scan Duration**: ${report.durationMs} ms")
        appendLine("- **Risk Assessment**: **${report.riskLevel}** (score: `${report.riskScore}`)")

        report.repository?.let { repo ->
            appendLine()
            appendLine("## Repository Details")
            appendLine()
            appendLine("- **Target**: `${report.target}`")
            repo.branch?.let { appendLine("- **Branch**: `$it`") }
            repo.commitHash?.let { appendLine("- **Commit**: `$it`") }
            appendLine("- **Files Scanned**: ${repo.fileCount}")
            if (repo.gradleModules.isNotEmpty()) {
                appendLine("- **Gradle Modules**: ${repo.gradleModules.joinToString(", ") { "`$it`" }}")
            }
            if (repo.discoveredApks.isNotEmpty()) {
                appendLine("- **Discovered APKs**: ${repo.discoveredApks.joinToString(", ") { "`$it`" }}")
            }
        }

        apk?.signatureVerification?.let { sig ->
            appendLine()
            appendLine("## \uD83D\uDD12 Signature & Integrity")
            appendLine()
            val statusText = if (sig.verified) "Verified" else "Failed"
            appendLine("- **Verified by apksig**: $statusText")
            appendLine("- **Number of certificates**: ${sig.certificates.size}")
            appendLine(
                "- **V1 Scheme**: ${schemeIcon(sig.v1Verified)} | " +
                    "**V2 Scheme**: ${schemeIcon(sig.v2Verified)} | " +
                    "**V3 Scheme**: ${schemeIcon(sig.v3Verified)} | " +
                    "**V4 Scheme**: ${schemeIcon(sig.v4Verified)}"
            )
            sig.certificates.forEachIndexed { idx, cert ->
                appendLine("  - **Certificate #${idx + 1}**")
                appendLine("    - **Key Algorithm Name**: `${cert.keyAlgorithm}`")
                appendLine("    - **Subject**: `${cert.subject}`")
                appendLine("    - **Not Before**: `${cert.notBeforeIso}`")
                appendLine("    - **Not After**: `${cert.notAfterIso}`")
                appendLine("    - **SHA-256**: `${cert.sha256}`")
                val keySpec = if (cert.publicKeySizeBits != null) {
                    "${cert.publicKeyAlgorithm}/${cert.publicKeySizeBits}"
                } else {
                    cert.publicKeyAlgorithm
                }
                appendLine("    - **Public Key Algorithm/Size (bits)**: `$keySpec`")
            }
            if (sig.errors.isNotEmpty()) {
                appendLine("- **Errors**: ${sig.errors.joinToString("; ")}")
            }
        }

        val dangerousDetails = resolveDangerousDetails(report)
        val dangerousFlags = m?.dangerousFlags.orEmpty()
        val dangerousFilters = m?.dangerousIntentFilters.orEmpty()

        appendLine()
        appendLine("## \u26A0\uFE0F Security & Risk Flags")
        appendLine()
        appendLine("- **Dangerous Permissions (${dangerousDetails.size})**:")
        if (dangerousDetails.isEmpty()) {
            appendLine("  - None detected")
        } else {
            for (perm in dangerousDetails) {
                appendLine("  - `${perm.name}` (`${perm.protectionLevel}` · ${perm.category}) — ${perm.description}")
            }
        }
        appendLine(
            "- **Dangerous Flags (${dangerousFlags.size})**: " +
                if (dangerousFlags.isEmpty()) "None detected" else dangerousFlags.joinToString(", ") { "`$it`" }
        )
        appendLine(
            "- **Dangerous Intent Filters (${dangerousFilters.size})**: " +
                if (dangerousFilters.isEmpty()) "None detected" else dangerousFilters.joinToString(", ") { "`$it`" }
        )

        val allPermDetails = resolveAllPermissionDetails(report)
        appendLine()
        appendLine("## \uD83D\uDCCB Requested Permissions (${allPermDetails.size})")
        appendLine()
        if (allPermDetails.isEmpty()) {
            appendLine("None requested")
        } else {
            appendLine("| Permission | Level | Category | Description |")
            appendLine("| --- | --- | --- | --- |")
            for (perm in allPermDetails) {
                appendLine("| `${perm.name}` | `${perm.protectionLevel}` | ${escapeCell(perm.category)} | ${escapeCell(perm.description)} |")
            }
        }

        appendLine()
        appendLine("## \uD83D\uDCE6 Libraries & Anti-Features")
        appendLine()
        appendLine("- **Offending Libraries (${report.offendingLibraries.size})**:")
        if (report.offendingLibraries.isEmpty()) {
            appendLine("  - None detected")
        } else {
            for (lib in report.offendingLibraries) {
                appendLine("  - ${formatLibraryMarkdown(lib)}")
            }
        }
        appendLine(
            "- **Detected Anti-Features**: " +
                if (report.antiFeatures.isEmpty()) "None detected" else report.antiFeatures.joinToString(", ")
        )
        appendLine("- **Detected Third-Party Libraries (${report.detectedLibraries.size})**:")
        if (report.detectedLibraries.isEmpty()) {
            appendLine("  - None detected")
        } else {
            for (lib in report.detectedLibraries) {
                appendLine("  - ${formatLibraryMarkdown(lib)}")
            }
        }

        val nonInfoFindings = report.findings.filter { it.id != "MANIFEST_DANGEROUS_PERMISSIONS" }
        if (nonInfoFindings.isNotEmpty()) {
            appendLine()
            appendLine("## Additional Findings (${nonInfoFindings.size})")
            appendLine()
            appendLine("| Severity | ID | Title | Location |")
            appendLine("| --- | --- | --- | --- |")
            for (f in nonInfoFindings.take(40)) {
                val loc = f.location?.let { "`$it`" } ?: "-"
                appendLine("| **${f.severity}** | `${f.id}` | ${escapeCell(f.title)} | $loc |")
            }
        }
    }

    private fun formatLibraryMarkdown(lib: DetectedLibrary): String = buildString {
        append("**${lib.name}**")
        lib.version?.let { append(" `v$it`") }
        append(" (${lib.category})")
        lib.packagePrefix?.let { append(" — `$it`") }
        lib.source?.let { append(" _[$it]_") }
        lib.offendingReason?.let { append(" — **Reason**: $it") }
    }

    private fun schemeIcon(enabled: Boolean): String = if (enabled) "\u2705" else "\u274C"

    private fun escapeCell(text: String): String =
        text.replace("|", "\\|").replace("\n", " ")
}

object TerminalReportFormatter {
    fun format(report: ScanReport): String = buildString {
        val m = report.manifest
        val apk = report.apk

        appendLine("App Information")
        appendLine()
        appendLine("    App Name: ${m?.appName ?: "Unknown"}")
        appendLine("    App ID (Package): ${m?.packageName ?: "unknown"}")
        val versionLine = when {
            m?.versionName != null && m.versionCode != null -> "${m.versionName} (Code: ${m.versionCode})"
            m?.versionName != null -> m.versionName
            m?.versionCode != null -> "Code: ${m.versionCode}"
            else -> "Unknown"
        }
        appendLine("    Version: $versionLine")
        appendLine("    Target SDK: ${m?.targetSdk ?: "?"} | Min SDK: ${m?.minSdk ?: "?"}")
        apk?.let { appendLine("    File SHA-256: ${it.sha256}") }
        appendLine("    Scan Duration: ${report.durationMs} ms")

        report.repository?.let { repo ->
            appendLine("    Repository Target: ${report.target}")
            if (repo.branch != null || repo.commitHash != null) {
                appendLine("    Branch / Commit: ${repo.branch ?: "?"} / ${repo.commitHash ?: "?"}")
            }
            if (repo.gradleModules.isNotEmpty()) {
                appendLine("    Gradle Modules: ${repo.gradleModules.joinToString(", ")}")
            }
        }

        apk?.signatureVerification?.let { sig ->
            appendLine()
            appendLine("\uD83D\uDD12 Signature & Integrity")
            appendLine()
            appendLine("    Verified by apksig: ${if (sig.verified) "Verified" else "Failed"}")
            appendLine("    Number of certificates: ${sig.certificates.size}")
            appendLine(
                "    V1 Scheme: ${schemeIcon(sig.v1Verified)} | " +
                    "V2 Scheme: ${schemeIcon(sig.v2Verified)} | " +
                    "V3 Scheme: ${schemeIcon(sig.v3Verified)} | " +
                    "V4 Scheme: ${schemeIcon(sig.v4Verified)}"
            )
            sig.certificates.forEachIndexed { index, cert ->
                appendLine("        Certificate [APK Scan] #${index + 1}")
                appendLine("            Key Algorithm Name: ${cert.keyAlgorithm}")
                appendLine("            Subject:")
                appendLine("            ${cert.subject}")
                appendLine("            Not Before: ${cert.notBeforeIso}")
                appendLine("            Not After: ${cert.notAfterIso}")
                appendLine("            SHA-256: ${cert.sha256}")
                appendLine("            Public Key")
                val keySpec = if (cert.publicKeySizeBits != null) {
                    "${cert.publicKeyAlgorithm}/${cert.publicKeySizeBits}"
                } else {
                    cert.publicKeyAlgorithm
                }
                appendLine("                Algorithm/Size (bits): $keySpec")
            }
            if (sig.errors.isNotEmpty()) {
                appendLine("    Verification Errors: ${sig.errors.joinToString("; ")}")
            }
        }

        val dangerousDetails = resolveDangerousDetails(report)
        val dangerousFlags = m?.dangerousFlags.orEmpty()
        val dangerousFilters = m?.dangerousIntentFilters.orEmpty()

        appendLine()
        appendLine("\u26A0\uFE0F Security & Risk Flags")
        appendLine()
        if (dangerousDetails.isEmpty()) {
            appendLine("    Dangerous Permissions (0): None detected")
        } else {
            appendLine("    Dangerous Permissions (${dangerousDetails.size}):")
            for (perm in dangerousDetails) {
                appendLine("        - ${perm.name} [${perm.protectionLevel} | ${perm.category}]")
                appendLine("          ${perm.description}")
            }
        }
        appendLine(
            "    Dangerous Flags (${dangerousFlags.size}): " +
                if (dangerousFlags.isEmpty()) "None detected" else dangerousFlags.joinToString(", ")
        )
        appendLine(
            "    Dangerous Intent Filters (${dangerousFilters.size}): " +
                if (dangerousFilters.isEmpty()) "None detected" else dangerousFilters.joinToString(", ")
        )

        val allPermDetails = resolveAllPermissionDetails(report)
        appendLine()
        appendLine("\uD83D\uDCCB Requested Permissions (${allPermDetails.size})")
        appendLine()
        if (allPermDetails.isEmpty()) {
            appendLine("    None requested")
        } else {
            for (perm in allPermDetails) {
                appendLine("    - ${perm.name} [${perm.protectionLevel} | ${perm.category}]")
                appendLine("      ${perm.description}")
            }
        }

        appendLine()
        appendLine("\uD83D\uDCE6 Libraries & Anti-Features")
        appendLine()
        if (report.offendingLibraries.isEmpty()) {
            appendLine("    Offending Libraries (0): None detected")
        } else {
            appendLine("    Offending Libraries (${report.offendingLibraries.size}):")
            for (lib in report.offendingLibraries) {
                appendLine("        - ${formatLibraryTerminal(lib)}")
            }
        }
        appendLine(
            "    Detected Anti-Features: " +
                if (report.antiFeatures.isEmpty()) "None detected" else report.antiFeatures.joinToString(", ")
        )
        if (report.detectedLibraries.isEmpty()) {
            appendLine("    Detected Third-Party Libraries (0): None detected")
        } else {
            appendLine("    Detected Third-Party Libraries (${report.detectedLibraries.size}):")
            for (lib in report.detectedLibraries) {
                appendLine("        - ${formatLibraryTerminal(lib)}")
            }
        }

        val nonInfoFindings = report.findings.filter { it.id != "MANIFEST_DANGEROUS_PERMISSIONS" }
        if (nonInfoFindings.isNotEmpty()) {
            appendLine()
            appendLine("Additional Findings (${nonInfoFindings.size})")
            appendLine()
            for (f in nonInfoFindings) {
                appendLine("    [${f.severity}] ${f.id}: ${f.title}")
                f.location?.let { appendLine("      at: $it") }
                appendLine("      ${f.description}")
                f.remediation?.let { appendLine("      fix: $it") }
            }
        }
    }

    private fun formatLibraryTerminal(lib: DetectedLibrary): String = buildString {
        append(lib.name)
        lib.version?.let { append(" v$it") }
        append(" (${lib.category})")
        lib.packagePrefix?.let { append(" | pkg=$it") }
        lib.source?.let { append(" | via $it") }
        lib.offendingReason?.let { append(" — $it") }
    }

    private fun schemeIcon(enabled: Boolean): String = if (enabled) "\u2705" else "\u274C"
}

private fun resolveAllPermissionDetails(report: ScanReport): List<PermissionDetail> {
    val m = report.manifest ?: return emptyList()
    return m.permissionDetails.ifEmpty { PermissionCatalog.describeAll(m.permissions) }
}

private fun resolveDangerousDetails(report: ScanReport): List<PermissionDetail> {
    val m = report.manifest ?: return emptyList()
    return m.dangerousPermissionDetails.ifEmpty { PermissionCatalog.describeAll(m.dangerousPermissions) }
}
