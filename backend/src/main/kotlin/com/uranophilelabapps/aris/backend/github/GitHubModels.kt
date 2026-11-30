/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.github

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class GitHubUser(
    val login: String
)

@Serializable
data class GitHubRepository(
    @SerialName("full_name") val fullName: String,
    @SerialName("clone_url") val cloneUrl: String? = null,
    @SerialName("html_url") val htmlUrl: String? = null,
    val owner: GitHubUser? = null,
    val name: String? = null
)

@Serializable
data class GitHubIssue(
    val number: Int,
    val title: String = "",
    val body: String? = null,
    val user: GitHubUser? = null,
    @SerialName("html_url") val htmlUrl: String? = null
)

@Serializable
data class GitHubComment(
    val id: Long,
    val body: String = "",
    val user: GitHubUser? = null,
    @SerialName("html_url") val htmlUrl: String? = null
)

@Serializable
data class GitHubWebhookPayload(
    val action: String? = null,
    val issue: GitHubIssue? = null,
    val comment: GitHubComment? = null,
    val repository: GitHubRepository? = null,
    val sender: GitHubUser? = null
)

@Serializable
data class CreateIssueCommentRequest(
    val body: String
)
