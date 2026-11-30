/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.config

data class ArisConfig(
    val host: String = "0.0.0.0",
    val port: Int = 8080,
    val apiBearerToken: String? = null,
    val githubWebhookSecret: String? = null,
    val githubToken: String? = null,
    val githubApiBaseUrl: String = "https://api.github.com",
    val allowedUsers: Set<String> = emptySet(),
    val maxConcurrentScans: Int = 4
) {
    companion object {
        fun fromEnv(env: Map<String, String> = System.getenv()): ArisConfig {
            val port = env["ARIS_PORT"]?.toIntOrNull()
                ?: env["PORT"]?.toIntOrNull()
                ?: 8080
            val host = env["ARIS_HOST"]?.takeIf { it.isNotBlank() } ?: "0.0.0.0"
            val apiBearerToken = env["ARIS_AUTH_TOKEN"]?.takeIf { it.isNotBlank() }
            val webhookSecret = env["ARIS_WEBHOOK_SECRET"]?.takeIf { it.isNotBlank() }
                ?: env["GITHUB_WEBHOOK_SECRET"]?.takeIf { it.isNotBlank() }
            val githubToken = env["GITHUB_TOKEN"]?.takeIf { it.isNotBlank() }
                ?: env["ARIS_GITHUB_TOKEN"]?.takeIf { it.isNotBlank() }
            val githubApiBaseUrl = env["ARIS_GITHUB_API_URL"]?.takeIf { it.isNotBlank() }
                ?.trimEnd('/')
                ?: "https://api.github.com"

            val rawUsers = env["ARIS_ALLOWED_USERS"]?.trim().orEmpty()
            val allowedUsers = if (rawUsers.isBlank() || rawUsers == "*") {
                emptySet()
            } else {
                rawUsers.split(',')
                    .map { it.trim().lowercase() }
                    .filter { it.isNotEmpty() }
                    .toSet()
            }

            val maxConcurrent = env["ARIS_MAX_CONCURRENT_SCANS"]?.toIntOrNull()?.coerceIn(1, 16) ?: 4

            return ArisConfig(
                host = host,
                port = port,
                apiBearerToken = apiBearerToken,
                githubWebhookSecret = webhookSecret,
                githubToken = githubToken,
                githubApiBaseUrl = githubApiBaseUrl,
                allowedUsers = allowedUsers,
                maxConcurrentScans = maxConcurrent
            )
        }
    }
}
