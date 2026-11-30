/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.github

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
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
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory

interface GitHubIssueCommenter {
    suspend fun postIssueComment(owner: String, repo: String, issueNumber: Int, body: String)
}

class KtorGitHubApiClient(
    private val baseUrl: String,
    private val token: String?,
    private val httpClient: HttpClient = defaultHttpClient()
) : GitHubIssueCommenter {
    private val logger = LoggerFactory.getLogger(KtorGitHubApiClient::class.java)

    override suspend fun postIssueComment(owner: String, repo: String, issueNumber: Int, body: String) {
        if (token.isNullOrBlank()) {
            logger.warn("GITHUB_TOKEN is not configured; skipping issue comment on {}/{}#{}", owner, repo, issueNumber)
            return
        }

        val url = "$baseUrl/repos/$owner/$repo/issues/$issueNumber/comments"
        val response = httpClient.post(url) {
            header(HttpHeaders.Authorization, "Bearer $token")
            header(HttpHeaders.Accept, "application/vnd.github+json")
            header("X-GitHub-Api-Version", "2022-11-28")
            header(HttpHeaders.UserAgent, "ARIS-Scanner/1.0")
            contentType(ContentType.Application.Json)
            setBody(CreateIssueCommentRequest(body))
        }

        if (!response.status.isSuccess()) {
            val responseText = response.bodyAsText()
            error("GitHub API comment failed (${response.status.value}): $responseText")
        }
    }

    companion object {
        fun defaultHttpClient(): HttpClient = HttpClient(CIO) {
            install(ContentNegotiation) {
                json(
                    Json {
                        ignoreUnknownKeys = true
                        encodeDefaults = true
                    }
                )
            }
        }
    }
}
