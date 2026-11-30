/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.routes

import com.uranophilelabapps.aris.backend.config.ArisConfig
import com.uranophilelabapps.aris.backend.jobs.ScanJobService
import com.uranophilelabapps.aris.backend.security.AuthUtils
import com.uranophilelabapps.aris.scanner.model.ScanReport
import com.uranophilelabapps.aris.scanner.report.MarkdownReportFormatter
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.header
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable

@Serializable
data class ScanRequest(val target: String)

@Serializable
data class HealthResponse(
    val status: String,
    val service: String
)

@Serializable
data class ErrorResponse(
    val error: String
)

fun Route.registerApiRoutes(
    config: ArisConfig,
    jobService: ScanJobService,
    scanExecutor: suspend (String) -> ScanReport
) {
    get("/health") {
        call.respond(HealthResponse(status = "ok", service = "aris-backend"))
    }

    route("/api/v1") {
        post("/scan") {
            if (!checkBearerAuth(config, call.request.header(HttpHeaders.Authorization))) {
                call.respond(HttpStatusCode.Unauthorized, ErrorResponse("Unauthorized"))
                return@post
            }

            val req = call.receive<ScanRequest>()
            val target = req.target.trim()
            if (target.isEmpty()) {
                call.respond(HttpStatusCode.BadRequest, ErrorResponse("Field 'target' must not be blank"))
                return@post
            }

            val report = scanExecutor(target)
            val format = call.request.queryParameters["format"]
            if (format.equals("markdown", ignoreCase = true)) {
                call.respondText(MarkdownReportFormatter.format(report), ContentType.Text.Plain)
            } else {
                call.respond(HttpStatusCode.OK, report)
            }
        }

        post("/jobs") {
            if (!checkBearerAuth(config, call.request.header(HttpHeaders.Authorization))) {
                call.respond(HttpStatusCode.Unauthorized, ErrorResponse("Unauthorized"))
                return@post
            }

            val req = call.receive<ScanRequest>()
            val target = req.target.trim()
            if (target.isEmpty()) {
                call.respond(HttpStatusCode.BadRequest, ErrorResponse("Field 'target' must not be blank"))
                return@post
            }

            val job = jobService.submit(target)
            call.respond(HttpStatusCode.Accepted, job)
        }

        get("/jobs/{id}") {
            if (!checkBearerAuth(config, call.request.header(HttpHeaders.Authorization))) {
                call.respond(HttpStatusCode.Unauthorized, ErrorResponse("Unauthorized"))
                return@get
            }

            val id = call.parameters["id"].orEmpty()
            val job = jobService.get(id)
            if (job == null) {
                call.respond(HttpStatusCode.NotFound, ErrorResponse("Job '$id' not found"))
            } else {
                call.respond(HttpStatusCode.OK, job)
            }
        }
    }
}

private fun checkBearerAuth(config: ArisConfig, authHeader: String?): Boolean {
    val expected = config.apiBearerToken ?: return true
    return AuthUtils.verifyBearerToken(authHeader, expected)
}
