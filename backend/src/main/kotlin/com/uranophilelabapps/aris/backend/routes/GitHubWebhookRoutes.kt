/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.routes

import com.uranophilelabapps.aris.backend.config.ArisConfig
import com.uranophilelabapps.aris.backend.github.GitHubIssueCommenter
import com.uranophilelabapps.aris.backend.github.GitHubWebhookPayload
import com.uranophilelabapps.aris.backend.jobs.ScanJobService
import com.uranophilelabapps.aris.backend.security.AuthUtils
import com.uranophilelabapps.aris.scanner.command.ArisCommand
import com.uranophilelabapps.aris.scanner.command.CommandParser
import com.uranophilelabapps.aris.scanner.report.MarkdownReportFormatter
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.header
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import io.ktor.utils.io.toByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory

@Serializable
data class WebhookAckResponse(
    val accepted: Boolean,
    val message: String,
    val jobId: String? = null
)

fun Route.registerGitHubWebhookRoutes(
    config: ArisConfig,
    jobService: ScanJobService,
    githubClient: GitHubIssueCommenter,
    json: Json
) {
    val logger = LoggerFactory.getLogger("GitHubWebhookRoutes")

    suspend fun handleWebhook(call: io.ktor.server.application.ApplicationCall) {
        val rawBody = call.receiveChannel().toByteArray()

        val secret = config.githubWebhookSecret
        if (secret != null) {
            val sig = call.request.header("X-Hub-Signature-256")
            if (!AuthUtils.verifyGitHubSignature(rawBody, sig, secret)) {
                call.respond(HttpStatusCode.Unauthorized, ErrorResponse("Invalid X-Hub-Signature-256"))
                return
            }
        }

        val eventType = call.request.header("X-GitHub-Event")?.lowercase().orEmpty()
        if (eventType == "ping") {
            call.respond(HttpStatusCode.OK, WebhookAckResponse(accepted = true, message = "pong"))
            return
        }

        if (eventType != "issue_comment" && eventType != "issues") {
            call.respond(
                HttpStatusCode.OK,
                WebhookAckResponse(accepted = false, message = "Ignored GitHub event '$eventType'")
            )
            return
        }

        val payload = runCatching {
            json.decodeFromString<GitHubWebhookPayload>(rawBody.toString(Charsets.UTF_8))
        }.getOrElse { err ->
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("Malformed webhook JSON: ${err.message}"))
            return
        }

        val action = payload.action?.lowercase()
        val allowedActions = if (eventType == "issue_comment") setOf("created", "edited") else setOf("opened", "edited")
        if (action !in allowedActions) {
            call.respond(
                HttpStatusCode.OK,
                WebhookAckResponse(accepted = false, message = "Ignored action '$action'")
            )
            return
        }

        val actor = payload.comment?.user?.login ?: payload.sender?.login ?: payload.issue?.user?.login
        if (!AuthUtils.isUserAllowed(actor, config.allowedUsers)) {
            call.respond(HttpStatusCode.Forbidden, ErrorResponse("User '$actor' is not permitted to trigger ARIS"))
            return
        }

        val text = when (eventType) {
            "issue_comment" -> payload.comment?.body.orEmpty()
            "issues" -> payload.issue?.body.orEmpty()
            else -> ""
        }

        val command = CommandParser.parse(text)
        if (command == null) {
            call.respond(
                HttpStatusCode.OK,
                WebhookAckResponse(accepted = false, message = "No /aris command found")
            )
            return
        }

        val repo = payload.repository
        val issue = payload.issue
        if (repo == null || issue == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("Missing repository or issue in webhook payload"))
            return
        }

        val parts = repo.fullName.split('/')
        if (parts.size != 2) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("Invalid repository full_name: ${repo.fullName}"))
            return
        }
        val (owner, repoName) = parts

        when (command) {
            is ArisCommand.Help -> {
                runCatching {
                    githubClient.postIssueComment(
                        owner = owner,
                        repo = repoName,
                        issueNumber = issue.number,
                        body = """
                            ### ARIS Commands
                            - `/aris scan <apprepo>` — Scan a GitHub repository (`owner/repo` or URL) or APK URL.
                            - `/aris help` — Show this help message.
                        """.trimIndent()
                    )
                }.onFailure { logger.warn("Failed to post help comment", it) }
                call.respond(HttpStatusCode.OK, WebhookAckResponse(accepted = true, message = "Posted help"))
            }

            is ArisCommand.Unknown -> {
                runCatching {
                    githubClient.postIssueComment(
                        owner = owner,
                        repo = repoName,
                        issueNumber = issue.number,
                        body = "Unrecognized ARIS command: `${command.rawCommand}`. Try `/aris scan <apprepo>`."
                    )
                }.onFailure { logger.warn("Failed to post unknown-command comment", it) }
                call.respond(
                    HttpStatusCode.OK,
                    WebhookAckResponse(accepted = false, message = "Unknown command: ${command.rawCommand}")
                )
            }

            is ArisCommand.Scan -> {
                val job = jobService.submit(
                    target = command.target,
                    onCompleted = { report ->
                        val markdown = MarkdownReportFormatter.format(report)
                        runCatching {
                            githubClient.postIssueComment(owner, repoName, issue.number, markdown)
                        }.onFailure { err ->
                            logger.error("Failed to post scan report comment to {}/{}#{}", owner, repoName, issue.number, err)
                        }
                    },
                    onFailed = { err ->
                        runCatching {
                            githubClient.postIssueComment(
                                owner = owner,
                                repo = repoName,
                                issueNumber = issue.number,
                                body = "### ARIS Scan Failed\n- **Target**: `${command.target}`\n- **Error**: `${err.message ?: "Unknown error"}`"
                            )
                        }.onFailure { postErr ->
                            logger.error("Failed to post failure comment", postErr)
                        }
                    }
                )
                call.respond(
                    HttpStatusCode.Accepted,
                    WebhookAckResponse(
                        accepted = true,
                        message = "Scan queued for ${command.target}",
                        jobId = job.id
                    )
                )
            }
        }
    }

    post("/webhook/github") { handleWebhook(call) }
    post("/webhook") { handleWebhook(call) }
}
