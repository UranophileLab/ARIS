/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend

import com.uranophilelabapps.aris.backend.config.ArisConfig
import com.uranophilelabapps.aris.backend.github.GitHubIssueCommenter
import com.uranophilelabapps.aris.backend.github.KtorGitHubApiClient
import com.uranophilelabapps.aris.backend.jobs.ScanJobService
import com.uranophilelabapps.aris.backend.routes.ErrorResponse
import com.uranophilelabapps.aris.backend.routes.registerApiRoutes
import com.uranophilelabapps.aris.backend.routes.registerGitHubWebhookRoutes
import com.uranophilelabapps.aris.scanner.ArisScanner
import com.uranophilelabapps.aris.scanner.model.ScanReport
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.response.respond
import io.ktor.server.routing.routing
import kotlinx.serialization.json.Json
import org.slf4j.event.Level

val ArisJson: Json = Json {
    prettyPrint = true
    ignoreUnknownKeys = true
    encodeDefaults = true
}

fun Application.configureArisModule(
    config: ArisConfig = ArisConfig.fromEnv(),
    scanExecutor: suspend (String) -> ScanReport = ArisScanner::scan,
    githubClient: GitHubIssueCommenter = KtorGitHubApiClient(
        baseUrl = config.githubApiBaseUrl,
        token = config.githubToken
    )
) {
    install(CallLogging) {
        level = Level.INFO
    }

    install(ContentNegotiation) {
        json(ArisJson)
    }

    install(StatusPages) {
        exception<IllegalArgumentException> { call, cause ->
            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(cause.message ?: "Bad request")
            )
        }
        exception<Throwable> { call, cause ->
            call.respond(
                HttpStatusCode.InternalServerError,
                ErrorResponse(cause.message ?: "Internal server error")
            )
        }
    }

    val jobService = ScanJobService(
        maxConcurrentScans = config.maxConcurrentScans,
        scanExecutor = scanExecutor
    )

    routing {
        registerApiRoutes(config, jobService, scanExecutor)
        registerGitHubWebhookRoutes(config, jobService, githubClient, ArisJson)
    }
}

object ArisServer {
    fun start(
        config: ArisConfig = ArisConfig.fromEnv(),
        wait: Boolean = true
    ): AutoCloseable {
        val server = embeddedServer(Netty, host = config.host, port = config.port) {
            configureArisModule(config)
        }
        server.start(wait = wait)
        return AutoCloseable { server.stop(gracePeriodMillis = 1000, timeoutMillis = 5000) }
    }
}

fun main() {
    val config = ArisConfig.fromEnv()
    ArisServer.start(config = config, wait = true)
}
