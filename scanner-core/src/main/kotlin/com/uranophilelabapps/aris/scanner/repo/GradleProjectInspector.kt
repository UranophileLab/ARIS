/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.repo

import com.uranophilelabapps.aris.scanner.model.ScanFinding
import com.uranophilelabapps.aris.scanner.model.Severity
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.relativeTo

data class GradleInspectionResult(
    val modules: List<String>,
    val dependencies: List<String>,
    val minSdk: Int?,
    val targetSdk: Int?,
    val applicationId: String?,
    val findings: List<ScanFinding>
)

object GradleProjectInspector {
    private val includeRegex = Regex("""include\s*\(([^)]+)\)|include\s+([^\r\n]+)""")
    private val quotedModuleRegex = Regex("""["'](:[^"']+)["']""")
    private val stringDepRegex = Regex("""(?:implementation|api|compileOnly|runtimeOnly|kapt|ksp|testImplementation|androidTestImplementation)\s*\(?\s*["']([^"'\s]+:[^"'\s]+(?::[^"'\s]+)?)["']""")
    private val tomlModuleRegex = Regex("""module\s*=\s*["']([^"']+)["']""")
    private val tomlGroupNameRegex = Regex("""group\s*=\s*["']([^"']+)["']\s*,\s*name\s*=\s*["']([^"']+)["']""")
    private val appIdRegex = Regex("""applicationId\s*=?\s*["']([^"']+)["']""")
    private val minSdkRegex = Regex("""minSdk(?:Version)?\s*=?\s*(\d+)""")
    private val targetSdkRegex = Regex("""targetSdk(?:Version)?\s*=?\s*(\d+)""")
    private val httpRepoRegex = Regex("""url\s*=?\s*(?:uri\s*\(\s*)?["'](http://[^"']+)["']""")

    fun inspect(root: Path, files: List<Path>): GradleInspectionResult {
        val modules = sortedSetOf<String>()
        val dependencies = sortedSetOf<String>()
        val findings = mutableListOf<ScanFinding>()
        var minSdk: Int? = null
        var targetSdk: Int? = null
        var applicationId: String? = null

        val settingsFile = files.firstOrNull {
            it.name == "settings.gradle.kts" || it.name == "settings.gradle"
        }
        if (settingsFile != null) {
            val content = settingsFile.readText()
            includeRegex.findAll(content).forEach { match ->
                val segment = match.groupValues[1].ifBlank { match.groupValues[2] }
                quotedModuleRegex.findAll(segment).forEach { mod ->
                    modules += mod.groupValues[1]
                }
            }
            val rel = settingsFile.relativeTo(root).toString()
            httpRepoRegex.findAll(content).forEach { m ->
                findings += ScanFinding(
                    id = "GRADLE_INSECURE_REPO",
                    title = "Insecure HTTP Gradle repository",
                    description = "Repository uses unencrypted HTTP URL: ${m.groupValues[1]}",
                    severity = Severity.HIGH,
                    category = "Supply Chain",
                    location = rel,
                    remediation = "Switch repository URL to HTTPS."
                )
            }
        }

        val buildFiles = files.filter {
            it.name == "build.gradle.kts" || it.name == "build.gradle"
        }
        for (buildFile in buildFiles) {
            val rel = buildFile.relativeTo(root).toString()
            val text = runCatching { buildFile.readText() }.getOrDefault("")

            stringDepRegex.findAll(text).forEach { m ->
                dependencies += m.groupValues[1]
            }
            if (applicationId == null) {
                applicationId = appIdRegex.find(text)?.groupValues?.get(1)
            }
            if (minSdk == null) {
                minSdk = minSdkRegex.find(text)?.groupValues?.get(1)?.toIntOrNull()
            }
            if (targetSdk == null) {
                targetSdk = targetSdkRegex.find(text)?.groupValues?.get(1)?.toIntOrNull()
            }
            httpRepoRegex.findAll(text).forEach { m ->
                findings += ScanFinding(
                    id = "GRADLE_INSECURE_REPO",
                    title = "Insecure HTTP Gradle repository",
                    description = "Repository uses unencrypted HTTP URL: ${m.groupValues[1]}",
                    severity = Severity.HIGH,
                    category = "Supply Chain",
                    location = rel,
                    remediation = "Switch repository URL to HTTPS."
                )
            }
            if (text.contains("storePassword") && text.contains("keyPassword")) {
                val hasHardcodedPass = Regex("""(?:storePassword|keyPassword)\s*=?\s*["'][^"']{3,}["']""")
                    .containsMatchIn(text)
                if (hasHardcodedPass) {
                    findings += ScanFinding(
                        id = "GRADLE_HARDCODED_SIGNING_PASSWORD",
                        title = "Hardcoded keystore password in Gradle build script",
                        description = "Signing keystore or key password appears hardcoded in $rel.",
                        severity = Severity.HIGH,
                        category = "Secrets",
                        location = rel,
                        remediation = "Load signing passwords from environment variables or an untracked properties file."
                    )
                }
            }
        }

        val tomlFiles = files.filter { it.extension == "toml" && it.name.contains("versions") }
        for (toml in tomlFiles) {
            val text = runCatching { Files.readString(toml) }.getOrDefault("")
            tomlModuleRegex.findAll(text).forEach { m ->
                dependencies += m.groupValues[1]
            }
            tomlGroupNameRegex.findAll(text).forEach { m ->
                dependencies += "${m.groupValues[1]}:${m.groupValues[2]}"
            }
        }

        return GradleInspectionResult(
            modules = modules.toList(),
            dependencies = dependencies.toList(),
            minSdk = minSdk,
            targetSdk = targetSdk,
            applicationId = applicationId,
            findings = findings
        )
    }
}
