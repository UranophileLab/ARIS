/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.security

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object AuthUtils {
    private const val HMAC_SHA256 = "HmacSHA256"

    fun verifyGitHubSignature(
        payloadBytes: ByteArray,
        signatureHeader: String?,
        secret: String
    ): Boolean {
        if (signatureHeader.isNullOrBlank()) return false
        val expectedHex = hmacSha256Hex(payloadBytes, secret)
        val expectedHeader = "sha256=$expectedHex"
        return MessageDigest.isEqual(
            expectedHeader.lowercase().toByteArray(Charsets.UTF_8),
            signatureHeader.trim().lowercase().toByteArray(Charsets.UTF_8)
        )
    }

    fun hmacSha256Hex(payloadBytes: ByteArray, secret: String): String {
        val mac = Mac.getInstance(HMAC_SHA256)
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), HMAC_SHA256))
        return mac.doFinal(payloadBytes).joinToString("") { "%02x".format(it) }
    }

    fun verifyBearerToken(authorizationHeader: String?, expectedToken: String): Boolean {
        if (authorizationHeader.isNullOrBlank()) return false
        val prefix = "Bearer "
        if (!authorizationHeader.startsWith(prefix, ignoreCase = true)) return false
        val provided = authorizationHeader.substring(prefix.length).trim()
        return MessageDigest.isEqual(
            expectedToken.toByteArray(Charsets.UTF_8),
            provided.toByteArray(Charsets.UTF_8)
        )
    }

    fun isUserAllowed(login: String?, allowedUsers: Set<String>): Boolean {
        if (allowedUsers.isEmpty()) return true
        val normalized = login?.trim()?.lowercase() ?: return false
        return normalized in allowedUsers
    }
}
