/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.cli

import com.uranophilelabapps.aris.backend.ArisJson
import com.uranophilelabapps.aris.backend.ArisServer
import com.uranophilelabapps.aris.backend.config.ArisConfig
import com.uranophilelabapps.aris.backend.routes.ScanRequest
import com.uranophilelabapps.aris.scanner.ArisScanner
import com.uranophilelabapps.aris.scanner.model.ScanReport
import com.uranophilelabapps.aris.scanner.model.Severity
import com.uranophilelabapps.aris.scanner.report.MarkdownReportFormatter
import com.uranophilelabapps.aris.scanner.report.TerminalReportFormatter
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import io.ktor.serialization.kotlinx.json.json
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import java.nio.file.Files
import java.nio.file.Paths
import kotlin.system.exitProcess

private const val ARIS_VERSION = "1.0.0"

private enum class OutputFormat {
    TERMINAL,
    MARKDOWN,
    JSON
}

fun main(args: Array<String>) {
    val code = runBlocking { execute(args.toList()) }
    exitProcess(code)
}

internal suspend fun execute(args: List<String>): Int {
    if (args.isEmpty()) {
        printHelp()
        return 1
    }

    val first = args[0].trim()
    return when {
        first in setOf("help", "--help", "-h") -> {
            printHelp()
            0
        }

        first in setOf("version", "--version", "-v") -> {
            println("ARIS $ARIS_VERSION")
            0
        }

        first == "server" -> runServer(args.drop(1))

        first == "scan" -> runScan(args.drop(1))

        first.startsWith("scan") && first.length > 4 -> {
            val inlineTarget = first.removePrefix("scan").trim(':', '=', ' ')
            runScan(listOf(inlineTarget) + args.drop(1))
        }

        else -> {
            System.err.println("Unknown command: '$first'")
            printHelp()
            1
        }
    }
}

private suspend fun runScan(args: List<String>): Int {
    var target: String? = null
    var format = OutputFormat.TERMINAL
    var outputPath: String? = null
    var remoteUrl: String? = null
    var token: String? = System.getenv("ARIS_AUTH_TOKEN")
    var failOn: Severity? = null

    var i = 0
    while (i < args.size) {
        when (val arg = args[i]) {
            "--json" -> format = OutputFormat.JSON
            "--markdown", "--md" -> format = OutputFormat.MARKDOWN
            "--output", "-o" -> {
                i++
                if (i >= args.size) {
                    System.err.println("Missing value for $arg")
                    return 1
                }
                outputPath = args[i]
            }

            "--remote", "-r" -> {
                i++
                if (i >= args.size) {
                    System.err.println("Missing value for $arg")
                    return 1
                }
                remoteUrl = args[i]
            }

            "--token", "-t" -> {
                i++
                if (i >= args.size) {
                    System.err.println("Missing value for $arg")
                    return 1
                }
                token = args[i]
            }

            "--fail-on" -> {
                i++
                if (i >= args.size) {
                    System.err.println("Missing value for --fail-on")
                    return 1
                }
                failOn = Severity.entries.firstOrNull { it.name.equals(args[i], ignoreCase = true) }
                    ?: run {
                        System.err.println("Invalid severity '${args[i]}'. Use: critical, high, medium, low, info")
                        return 1
                    }
            }

            "--help", "-h" -> {
                printHelp()
                return 0
            }

            else -> {
                if (arg.startsWith("-")) {
                    System.err.println("Unknown flag: $arg")
                    return 1
                }
                if (target == null) {
                    target = arg
                } else {
                    System.err.println("Unexpected extra argument: $arg")
                    return 1
                }
            }
        }
        i++
    }

    val resolvedTarget = target?.trim()?.takeIf { it.isNotEmpty() }
    if (resolvedTarget == null) {
        System.err.println("Missing <apprepo> target. Usage: ./aris scan <apprepo>")
        return 1
    }

    val report = runCatching {
        if (remoteUrl != null) {
            scanViaRemoteBackend(remoteUrl.trimEnd('/'), resolvedTarget, token)
        } else {
            ArisScanner.scan(resolvedTarget)
        }
    }.getOrElse { err ->
        System.err.println("Scan failed: ${err.message ?: err::class.simpleName}")
        return 1
    }

    val rendered = when (format) {
        OutputFormat.JSON -> ArisJson.encodeToString(report)
        OutputFormat.MARKDOWN -> MarkdownReportFormatter.format(report)
        OutputFormat.TERMINAL -> TerminalReportFormatter.format(report)
    }

    if (outputPath != null) {
        val path = Paths.get(outputPath).toAbsolutePath().normalize()
        path.parent?.let { Files.createDirectories(it) }
        Files.writeString(path, rendered + System.lineSeparator())
        println("Report written to $path")
    } else {
        println(rendered)
    }

    if (failOn != null) {
        val violated = report.findings.any { it.severity.ordinal <= failOn.ordinal } ||
            report.embeddedApkReports.any { sub -> sub.findings.any { it.severity.ordinal <= failOn.ordinal } }
        if (violated) {
            return 2
        }
    }

    return 0
}

private suspend fun scanViaRemoteBackend(baseUrl: String, target: String, token: String?): ScanReport {
    val client = HttpClient(CIO) {
        install(ContentNegotiation) {
            json(ArisJson)
        }
        install(HttpTimeout) {
            requestTimeoutMillis = 180_000
            connectTimeoutMillis = 15_000
        }
    }

    return client.use { http ->
        val response = http.post("$baseUrl/api/v1/scan") {
            contentType(ContentType.Application.Json)
            if (!token.isNullOrBlank()) {
                header(HttpHeaders.Authorization, "Bearer $token")
            }
            setBody(ScanRequest(target))
        }
        if (!response.status.isSuccess()) {
            error("Backend returned HTTP ${response.status.value}: ${response.bodyAsText()}")
        }
        response.body()
    }
}

private fun runServer(args: List<String>): Int {
    val envConfig = ArisConfig.fromEnv()
    var port = envConfig.port
    var host = envConfig.host

    var i = 0
    while (i < args.size) {
        when (val arg = args[i]) {
            "--port", "-p" -> {
                i++
                port = args.getOrNull(i)?.toIntOrNull() ?: run {
                    System.err.println("Invalid port value")
                    return 1
                }
            }

            "--host" -> {
                i++
                host = args.getOrNull(i) ?: run {
                    System.err.println("Missing host value")
                    return 1
                }
            }

            "--help", "-h" -> {
                printHelp()
                return 0
            }

            else -> {
                System.err.println("Unknown server flag: $arg")
                return 1
            }
        }
        i++
    }

    val effectiveConfig = envConfig.copy(host = host, port = port)
    println("Starting ARIS backend on http://${effectiveConfig.host}:${effectiveConfig.port}")
    ArisServer.start(effectiveConfig, wait = true)
    return 0
}

private fun printHelp() {
    println(
        """
        ARIS - Automated Repository & APK Security Inspector ($ARIS_VERSION)

        Usage:
          ./aris scan <apprepo> [options]
          ./aris server [--host 0.0.0.0] [--port 8080]
          ./aris version
          ./aris help

        Scan Targets (<apprepo>):
          - GitHub shorthand:      owner/repo
          - Git repository URL:    https://github.com/owner/repo
          - APK download URL:      https://example.com/app-release.apk
          - Local repo or APK:     ./path/to/repo  or  ./app.apk

        Scan Options:
          --json                   Print machine-readable JSON report
          --markdown, --md         Print Markdown report (same format posted to GitHub issues)
          --output, -o <file>      Write report output to a file
          --remote, -r <url>       Run scan through a running ARIS backend server
          --token, -t <token>      Bearer token for --remote backend (or ARIS_AUTH_TOKEN env)
          --fail-on <severity>     Exit with code 2 if any finding >= severity (critical|high|medium|low|info)

        Backend Environment Variables:
          ARIS_PORT                Server port (default: 8080)
          ARIS_HOST                Bind address (default: 0.0.0.0)
          ARIS_AUTH_TOKEN          Optional Bearer token for /api/v1/*
          ARIS_WEBHOOK_SECRET      Optional GitHub HMAC-SHA256 webhook secret (X-Hub-Signature-256)
          GITHUB_TOKEN             GitHub token used to post scan reports back onto issues
          ARIS_ALLOWED_USERS       Comma-separated GitHub usernames allowed to trigger scans (default: *)
        """.trimIndent()
    )
}
