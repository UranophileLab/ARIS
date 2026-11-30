/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner

import com.uranophilelabapps.aris.scanner.axml.BinaryXmlDecoder
import com.uranophilelabapps.aris.scanner.command.ArisCommand
import com.uranophilelabapps.aris.scanner.command.CommandParser
import com.uranophilelabapps.aris.scanner.model.RiskLevel
import com.uranophilelabapps.aris.scanner.model.Severity
import com.uranophilelabapps.aris.scanner.model.TargetKind
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ScannerCoreTest {

    @Test
    fun `command parser handles slash, dot-slash, and inline scan commands`() {
        val slash = CommandParser.parse("Please check this\n/aris scan octocat/Hello-World")
        assertEquals(ArisCommand.Scan("octocat/Hello-World"), slash)

        val dotSlash = CommandParser.parse("./aris scan https://github.com/example/app")
        assertEquals(ArisCommand.Scan("https://github.com/example/app"), dotSlash)

        val inline = CommandParser.parse("./aris scan<example/repo>")
        assertEquals(ArisCommand.Scan("example/repo"), inline)

        assertIs<ArisCommand.Help>(CommandParser.parse("/aris help"))
        assertNull(CommandParser.parse("Normal issue comment without command"))
    }

    @Test
    fun `scanner inspects local android project directory and reports findings`() = runBlocking {
        val tempDir = Files.createTempDirectory("aris-test-proj-")
        try {
            val mainDir = Files.createDirectories(tempDir.resolve("app/src/main/java/com/example"))
            Files.writeString(
                tempDir.resolve("settings.gradle.kts"),
                """include(":app")"""
            )
            Files.writeString(
                tempDir.resolve("app/build.gradle.kts"),
                """
                android {
                    defaultConfig {
                        applicationId = "com.example.demo"
                        minSdk = 26
                        targetSdk = 31
                    }
                }
                dependencies {
                    implementation("com.squareup.okhttp3:okhttp:4.12.0")
                }
                """.trimIndent()
            )
            Files.writeString(
                tempDir.resolve("app/src/main/AndroidManifest.xml"),
                """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
                    <uses-permission android:name="android.permission.INTERNET" />
                    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
                    <application android:debuggable="true" android:usesCleartextTraffic="true">
                        <service android:name=".SyncService" android:exported="true" />
                    </application>
                </manifest>
                """.trimIndent()
            )
            Files.writeString(
                mainDir.resolve("Api.kt"),
                """
                package com.example
                class Api {
                    val endpoint = "http://api.insecure-example.org/v1"
                    fun attach(webView: Any) {
                        // webView.addJavascriptInterface(this, "Bridge")
                    }
                }
                """.trimIndent()
            )

            val report = ArisScanner.scan(tempDir.toString())

            assertEquals(TargetKind.LOCAL_DIRECTORY, report.targetKind)
            assertEquals(RiskLevel.CRITICAL, report.riskLevel)
            assertEquals("com.example.demo", report.manifest?.packageName)
            assertTrue(report.repository?.gradleModules?.contains(":app") == true)
            assertTrue(report.repository?.dependencies?.contains("com.squareup.okhttp3:okhttp:4.12.0") == true)

            val ids = report.findings.map { it.id }.toSet()
            assertTrue("MANIFEST_DEBUGGABLE" in ids)
            assertTrue("MANIFEST_CLEARTEXT_TRAFFIC" in ids)
            assertTrue("MANIFEST_EXPORTED_NO_PERMISSION" in ids)
            assertTrue("CLEARTEXT_HTTP_URL" in ids)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `apk inspector decodes binary AXML manifest and flags unsigned APK`() = runBlocking {
        val tempDir = Files.createTempDirectory("aris-test-apk-")
        try {
            val apkPath = tempDir.resolve("sample-debug.apk")
            val axml = buildMinimalAxml(
                packageName = "com.example.axmlapp",
                permissionName = "android.permission.CAMERA"
            )

            ZipOutputStream(Files.newOutputStream(apkPath)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(axml)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(byteArrayOf(0x64, 0x65, 0x78, 0x0a))
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libcore.so"))
                zip.write(byteArrayOf(0x7f, 0x45, 0x4c, 0x46))
                zip.closeEntry()
            }

            // Quick sanity check on decoder directly
            val decoded = BinaryXmlDecoder.decode(axml)
            assertEquals("manifest", decoded.name)
            assertEquals("com.example.axmlapp", decoded.attr("package"))

            val report = ArisScanner.scan(apkPath.toString())
            assertEquals(TargetKind.APK_FILE, report.targetKind)
            assertEquals("com.example.axmlapp", report.manifest?.packageName)
            assertEquals(listOf("android.permission.CAMERA"), report.manifest?.permissions)
            assertEquals(1, report.apk?.dexCount)
            assertEquals(listOf("arm64-v8a"), report.apk?.nativeAbis)
            assertTrue(report.findings.any { it.id == "APK_UNSIGNED" && it.severity == Severity.CRITICAL })
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    private fun buildMinimalAxml(packageName: String, permissionName: String): ByteArray {
        val poolStrings = listOf(
            "manifest",
            "package",
            packageName,
            "uses-permission",
            "name",
            permissionName
        )

        val spData = ByteArrayOutputStream()
        val offsets = IntArray(poolStrings.size)
        for ((idx, s) in poolStrings.withIndex()) {
            offsets[idx] = spData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            spData.write(s.length)
            spData.write(utf8.size)
            spData.write(utf8)
            spData.write(0)
        }
        while (spData.size() % 4 != 0) spData.write(0)

        val spHeaderSize = 28
        val stringsStart = spHeaderSize + poolStrings.size * 4
        val spChunkSize = stringsStart + spData.size()
        val spBuf = ByteBuffer.allocate(spChunkSize).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(0x0001) // RES_STRING_POOL_TYPE
        spBuf.putShort(spHeaderSize.toShort())
        spBuf.putInt(spChunkSize)
        spBuf.putInt(poolStrings.size)
        spBuf.putInt(0) // styleCount
        spBuf.putInt(0x00000100) // UTF-8 flag
        spBuf.putInt(stringsStart)
        spBuf.putInt(0) // stylesStart
        offsets.forEach { spBuf.putInt(it) }
        spBuf.put(spData.toByteArray())

        fun startElement(nameIdx: Int, attrNameIdx: Int, attrValueIdx: Int): ByteArray {
            val chunkSize = 16 + 20 + 20
            val b = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
            b.putShort(0x0102)
            b.putShort(16)
            b.putInt(chunkSize)
            b.putInt(1) // line
            b.putInt(-1) // comment
            b.putInt(-1) // ns
            b.putInt(nameIdx)
            b.putShort(20) // attrStart
            b.putShort(20) // attrSize
            b.putShort(1) // attrCount
            b.putShort(0) // idIndex
            b.putShort(0) // classIndex
            b.putShort(0) // styleIndex
            // single attribute
            b.putInt(-1) // ns
            b.putInt(attrNameIdx)
            b.putInt(attrValueIdx)
            b.putShort(8) // typedValue size
            b.put(0) // res0
            b.put(0x03) // TYPE_STRING
            b.putInt(attrValueIdx)
            return b.array()
        }

        fun endElement(nameIdx: Int): ByteArray {
            val chunkSize = 24
            val b = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
            b.putShort(0x0103)
            b.putShort(16)
            b.putInt(chunkSize)
            b.putInt(1)
            b.putInt(-1)
            b.putInt(-1)
            b.putInt(nameIdx)
            return b.array()
        }

        val body = ByteArrayOutputStream()
        body.write(spBuf.array())
        body.write(startElement(0, 1, 2)) // <manifest package="...">
        body.write(startElement(3, 4, 5)) // <uses-permission android:name="..."/>
        body.write(endElement(3))
        body.write(endElement(0))

        val totalSize = 8 + body.size()
        val out = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(0x0003) // RES_XML_TYPE
        out.putShort(8)
        out.putInt(totalSize)
        out.put(body.toByteArray())
        return out.array()
    }
}
