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
import kotlin.io.path.relativeTo

object SourceSecurityScanner {
    private val scannableExtensions = setOf(
        "kt", "kts", "java", "xml", "json", "properties", "yml", "yaml", "env", "conf", "gradle"
    )

    private data class PatternRule(
        val id: String,
        val title: String,
        val description: String,
        val severity: Severity,
        val category: String,
        val regex: Regex,
        val remediation: String,
        val codeOnly: Boolean = false
    )

    private val rules = listOf(
        PatternRule(
            id = "SECRET_PRIVATE_KEY",
            title = "Private key material detected in repository",
            description = "PEM private key header found in tracked project file.",
            severity = Severity.CRITICAL,
            category = "Secrets",
            regex = Regex("""-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"""),
            remediation = "Remove private keys from repository history and store them in a secret manager."
        ),
        PatternRule(
            id = "SECRET_AWS_ACCESS_KEY",
            title = "Potential AWS Access Key ID detected",
            description = "Found string matching AWS Access Key pattern (AKIA...).",
            severity = Severity.CRITICAL,
            category = "Secrets",
            regex = Regex("""\bAKIA[0-9A-Z]{16}\b"""),
            remediation = "Revoke exposed AWS key and inject credentials via environment/CI secrets."
        ),
        PatternRule(
            id = "SECRET_GITHUB_TOKEN",
            title = "Potential GitHub token detected",
            description = "Found string matching GitHub personal access or fine-grained token prefix.",
            severity = Severity.CRITICAL,
            category = "Secrets",
            regex = Regex("""\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}\b"""),
            remediation = "Revoke token immediately and load tokens at runtime from environment variables."
        ),
        PatternRule(
            id = "SECRET_GOOGLE_API_KEY",
            title = "Google API key literal detected",
            description = "Found Google API key literal (AIza...) in project files.",
            severity = Severity.HIGH,
            category = "Secrets",
            regex = Regex("""\bAIza[0-9A-Za-z\-_]{35}\b"""),
            remediation = "Restrict API key by package/SHA-1 or move privileged calls behind a backend."
        ),
        PatternRule(
            id = "NET_TRUST_ALL_CERTS",
            title = "Custom TrustManager / TLS verification bypass",
            description = "Detected X509TrustManager or permissive HostnameVerifier that can disable TLS certificate validation.",
            severity = Severity.HIGH,
            category = "Cryptography & TLS",
            regex = Regex("""(?:X509TrustManager|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|HostnameVerifier\s*\{\s*[^}]*->\s*true\s*\})"""),
            remediation = "Use default platform TrustManager and strict certificate/hostname verification.",
            codeOnly = true
        ),
        PatternRule(
            id = "WEBVIEW_JS_BRIDGE",
            title = "WebView JavaScript bridge enabled",
            description = "addJavascriptInterface exposes Kotlin/Java objects to web content.",
            severity = Severity.HIGH,
            category = "WebView Security",
            regex = Regex("""\.addJavascriptInterface\s*\("""),
            remediation = "Only attach @JavascriptInterface to trusted HTTPS origins and validate all inputs.",
            codeOnly = true
        ),
        PatternRule(
            id = "STORAGE_WORLD_READABLE",
            title = "World-readable/writable file mode used",
            description = "MODE_WORLD_READABLE or MODE_WORLD_WRITEABLE exposes app files to other applications.",
            severity = Severity.HIGH,
            category = "Data Protection",
            regex = Regex("""\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"""),
            remediation = "Use Context.MODE_PRIVATE and FileProvider for controlled sharing.",
            codeOnly = true
        ),
        PatternRule(
            id = "RUNTIME_COMMAND_EXEC",
            title = "Dynamic OS command execution",
            description = "Runtime.getRuntime().exec or ProcessBuilder invocation found in app source.",
            severity = Severity.LOW,
            category = "Code Hygiene",
            regex = Regex("""(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\()"""),
            remediation = "Ensure arguments are strictly validated and avoid shell interpolation.",
            codeOnly = true
        )
    )

    private val cleartextUrlRegex = Regex("""\bhttp://(?!(?:schemas\.android\.com|www\.w3\.org|localhost|127\.0\.0\.1|10\.0\.2\.2|example\.com))[A-Za-z0-9.\-]+\.[A-Za-z]{2,}[^\s"'<>]*""")

    fun scan(root: Path, files: List<Path>): List<ScanFinding> {
        val findings = mutableListOf<ScanFinding>()
        val seenKeys = mutableSetOf<String>()
        val codeExtensions = setOf("kt", "java")

        for (file in files) {
            val ext = file.extension.lowercase()
            if (ext !in scannableExtensions) continue
            val size = runCatching { Files.size(file) }.getOrDefault(0L)
            if (size <= 0L || size > 1_000_000L) continue

            val rel = file.relativeTo(root).toString()
            val lines = runCatching { Files.readAllLines(file) }.getOrNull() ?: continue

            lines.forEachIndexed { idx, line ->
                val lineNo = idx + 1
                for (rule in rules) {
                    if (rule.codeOnly && ext !in codeExtensions) continue
                    if (rule.regex.containsMatchIn(line)) {
                        val dedupKey = "${rule.id}:$rel:$lineNo"
                        if (seenKeys.add(dedupKey)) {
                            findings += ScanFinding(
                                id = rule.id,
                                title = rule.title,
                                description = rule.description,
                                severity = rule.severity,
                                category = rule.category,
                                location = "$rel:$lineNo",
                                remediation = rule.remediation
                            )
                        }
                    }
                }

                if (ext in codeExtensions && cleartextUrlRegex.containsMatchIn(line)) {
                    val trimmed = line.trim()
                    if (!trimmed.startsWith("//") && !trimmed.startsWith("*")) {
                        val dedupKey = "CLEARTEXT_HTTP_URL:$rel:$lineNo"
                        if (seenKeys.add(dedupKey)) {
                            findings += ScanFinding(
                                id = "CLEARTEXT_HTTP_URL",
                                title = "Hardcoded cleartext HTTP URL in source code",
                                description = "Cleartext HTTP endpoint referenced in code.",
                                severity = Severity.MEDIUM,
                                category = "Network Security",
                                location = "$rel:$lineNo",
                                remediation = "Upgrade endpoint to HTTPS."
                            )
                        }
                    }
                }
            }
        }

        return findings
    }
}
