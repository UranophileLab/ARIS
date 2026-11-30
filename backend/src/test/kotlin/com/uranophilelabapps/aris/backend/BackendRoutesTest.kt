/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend

import com.uranophilelabapps.aris.backend.config.ArisConfig
import com.uranophilelabapps.aris.backend.github.GitHubIssueCommenter
import com.uranophilelabapps.aris.backend.routes.HealthResponse
import com.uranophilelabapps.aris.backend.routes.ScanRequest
import com.uranophilelabapps.aris.backend.routes.WebhookAckResponse
import com.uranophilelabapps.aris.backend.security.AuthUtils
import com.uranophilelabapps.aris.scanner.model.RiskLevel
import com.uranophilelabapps.aris.scanner.model.ScanFinding
import com.uranophilelabapps.aris.scanner.model.ScanReport
import com.uranophilelabapps.aris.scanner.model.Severity
import com.uranophilelabapps.aris.scanner.model.TargetKind
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class BackendRoutesTest {

    private fun fakeReport(target: String) = ScanReport(
        target = target,
        targetKind = TargetKind.GIT_REPOSITORY,
        scannedAtUtc = "2026-11-30T15:00:00Z",
        durationMs = 42,
        riskLevel = RiskLevel.HIGH,
        riskScore = 15,
        findings = listOf(
            ScanFinding(
                id = "TEST_FINDING",
                title = "Sample High Finding",
                description = "Synthetic finding for route test",
                severity = Severity.HIGH,
                category = "Test",
                location = "AndroidManifest.xml"
            )
        )
    )

    @Test
    fun `health endpoint and authenticated scan endpoint work`() = testApplication {
        val config = ArisConfig(apiBearerToken = "secret-token")
        application {
            configureArisModule(
                config = config,
                scanExecutor = { target -> fakeReport(target) }
            )
        }

        val healthRes = client.get("/health")
        assertEquals(HttpStatusCode.OK, healthRes.status)
        val health = ArisJson.decodeFromString<HealthResponse>(healthRes.bodyAsText())
        assertEquals("ok", health.status)

        val unauth = client.post("/api/v1/scan") {
            contentType(ContentType.Application.Json)
            setBody(ArisJson.encodeToString(ScanRequest("owner/repo")))
        }
        assertEquals(HttpStatusCode.Unauthorized, unauth.status)

        val okRes = client.post("/api/v1/scan") {
            header(HttpHeaders.Authorization, "Bearer secret-token")
            contentType(ContentType.Application.Json)
            setBody(ArisJson.encodeToString(ScanRequest("owner/repo")))
        }
        assertEquals(HttpStatusCode.OK, okRes.status)
        val report = ArisJson.decodeFromString<ScanReport>(okRes.bodyAsText())
        assertEquals("owner/repo", report.target)
        assertEquals(RiskLevel.HIGH, report.riskLevel)
    }

    @Test
    fun `github webhook verifies signature, executes scan, and posts issue comment`() = testApplication {
        val postedComment = CompletableDeferred<Triple<String, Int, String>>()
        val fakeGitHub = object : GitHubIssueCommenter {
            override suspend fun postIssueComment(owner: String, repo: String, issueNumber: Int, body: String) {
                postedComment.complete(Triple("$owner/$repo", issueNumber, body))
            }
        }

        val webhookSecret = "top-secret-hmac"
        val config = ArisConfig(
            githubWebhookSecret = webhookSecret,
            allowedUsers = setOf("octocat")
        )

        application {
            configureArisModule(
                config = config,
                scanExecutor = { target -> fakeReport(target) },
                githubClient = fakeGitHub
            )
        }

        val payloadJson = """
            {
              "action": "created",
              "issue": { "number": 42, "title": "Scan request" },
              "comment": {
                "id": 99,
                "body": "/aris scan example/android-app",
                "user": { "login": "octocat" }
              },
              "repository": { "full_name": "octocat/tracker" },
              "sender": { "login": "octocat" }
            }
        """.trimIndent()

        // Invalid signature must fail
        val badSig = client.post("/webhook/github") {
            header("X-GitHub-Event", "issue_comment")
            header("X-Hub-Signature-256", "sha256=deadbeef")
            contentType(ContentType.Application.Json)
            setBody(payloadJson)
        }
        assertEquals(HttpStatusCode.Unauthorized, badSig.status)

        // Valid signature triggers async scan + GitHub comment
        val validSig = "sha256=" + AuthUtils.hmacSha256Hex(payloadJson.toByteArray(), webhookSecret)
        val ackRes = client.post("/webhook/github") {
            header("X-GitHub-Event", "issue_comment")
            header("X-Hub-Signature-256", validSig)
            contentType(ContentType.Application.Json)
            setBody(payloadJson)
        }
        assertEquals(HttpStatusCode.Accepted, ackRes.status)
        val ack = ArisJson.decodeFromString<WebhookAckResponse>(ackRes.bodyAsText())
        assertTrue(ack.accepted)

        val (repoSlug, issueNum, commentBody) = withTimeout(5_000) { postedComment.await() }
        assertEquals("octocat/tracker", repoSlug)
        assertEquals(42, issueNum)
        assertTrue(commentBody.contains("App Information"))
        assertTrue(commentBody.contains("Security & Risk Flags"))
        assertTrue(commentBody.contains("TEST_FINDING"))
    }
}
