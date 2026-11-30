/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.cli

import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ArisCliTest {

    @Test
    fun `cli help and version succeed`() = runBlocking {
        assertEquals(0, execute(listOf("help")))
        assertEquals(0, execute(listOf("version")))
    }

    @Test
    fun `cli scans local directory and respects fail-on threshold`() = runBlocking {
        val tempDir = Files.createTempDirectory("aris-cli-test-")
        try {
            Files.writeString(
                tempDir.resolve("AndroidManifest.xml"),
                """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cli">
                    <application android:debuggable="true" />
                </manifest>
                """.trimIndent()
            )
            val reportOut = tempDir.resolve("report.json")

            val failCode = execute(
                listOf("scan", tempDir.toString(), "--json", "--output", reportOut.toString(), "--fail-on", "critical")
            )
            assertEquals(2, failCode)
            assertTrue(Files.exists(reportOut))
            val json = Files.readString(reportOut)
            assertTrue(json.contains("MANIFEST_DEBUGGABLE"))

            val okCode = execute(listOf("scan", tempDir.toString(), "--markdown"))
            assertEquals(0, okCode)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
