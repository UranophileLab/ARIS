/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.apk

import com.android.apksig.ApkVerifier
import com.uranophilelabapps.aris.scanner.axml.ArscDecoder
import com.uranophilelabapps.aris.scanner.axml.BinaryXmlDecoder
import com.uranophilelabapps.aris.scanner.axml.XmlNode
import com.uranophilelabapps.aris.scanner.libs.LibraryDetectionResult
import com.uranophilelabapps.aris.scanner.libs.LibraryDetector
import com.uranophilelabapps.aris.scanner.manifest.ManifestFindingsEvaluator
import com.uranophilelabapps.aris.scanner.manifest.PermissionCatalog
import com.uranophilelabapps.aris.scanner.model.ApkSummary
import com.uranophilelabapps.aris.scanner.model.CertificateInfo
import com.uranophilelabapps.aris.scanner.model.ExportedComponent
import com.uranophilelabapps.aris.scanner.model.ManifestSummary
import com.uranophilelabapps.aris.scanner.model.ScanFinding
import com.uranophilelabapps.aris.scanner.model.Severity
import com.uranophilelabapps.aris.scanner.model.SignatureVerification
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.zip.ZipFile

data class ApkInspectionResult(
    val apkSummary: ApkSummary,
    val manifestSummary: ManifestSummary?,
    val libraries: LibraryDetectionResult,
    val findings: List<ScanFinding>
)

object ApkInspector {
    private const val EOCD_MAGIC = 0x06054b50
    private val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
    private const val APK_SIG_V2_ID = 0x7109871a
    private const val APK_SIG_V3_ID = 0xf05368c0.toInt()
    private const val APK_SIG_V31_ID = 0x1b93ad61
    private val ISO_LOCAL_DATE_TIME = DateTimeFormatter.ISO_LOCAL_DATE_TIME

    fun inspect(apkPath: Path): ApkInspectionResult {
        val findings = mutableListOf<ScanFinding>()
        val fileBytesSize = Files.size(apkPath)
        val sha256 = sha256File(apkPath)
        val fileName = apkPath.fileName.toString()

        var dexCount = 0
        val abis = sortedSetOf<String>()
        val sigFiles = sortedSetOf<String>()
        var entryCount = 0
        var manifestSummary: ManifestSummary? = null
        var libraries = LibraryDetectionResult(emptyList(), emptyList(), emptyList())

        ZipFile(apkPath.toFile()).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                entryCount++
                val name = entry.name

                if (name.matches(Regex("""^classes\d*\.dex$"""))) {
                    dexCount++
                }
                if (name.startsWith("lib/") && name.endsWith(".so")) {
                    val parts = name.split('/')
                    if (parts.size >= 3 && parts[1].isNotBlank()) {
                        abis += parts[1]
                    }
                }
                if (name.startsWith("META-INF/") &&
                    (name.endsWith(".RSA", ignoreCase = true) ||
                        name.endsWith(".DSA", ignoreCase = true) ||
                        name.endsWith(".EC", ignoreCase = true))
                ) {
                    sigFiles += name
                }
            }

            val resourceTable = zip.getEntry("resources.arsc")?.let { arscEntry ->
                runCatching {
                    zip.getInputStream(arscEntry).use { ArscDecoder.decode(it.readBytes()) }
                }.getOrNull()
            }

            val manifestEntry = zip.getEntry("AndroidManifest.xml")
            if (manifestEntry != null) {
                val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                runCatching {
                    val root = BinaryXmlDecoder.decode(manifestBytes)
                    manifestSummary = extractManifestSummary(root, resourceTable)
                }.onFailure { err ->
                    findings += ScanFinding(
                        id = "APK_MANIFEST_DECODE_ERROR",
                        title = "Could not decode binary AndroidManifest.xml",
                        description = err.message ?: "Binary XML decode failed",
                        severity = Severity.MEDIUM,
                        category = "APK Structure",
                        location = "$fileName!/AndroidManifest.xml"
                    )
                }
            } else {
                findings += ScanFinding(
                    id = "APK_MISSING_MANIFEST",
                    title = "Missing AndroidManifest.xml in APK",
                    description = "Archive does not contain a root AndroidManifest.xml entry.",
                    severity = Severity.HIGH,
                    category = "APK Structure",
                    location = fileName
                )
            }

            libraries = LibraryDetector.detectFromApk(zip, manifestSummary?.packageName)
        }

        val verification = verifyWithApksig(apkPath, manifestSummary?.minSdk)
        val schemes = buildList {
            if (verification.v1Verified || sigFiles.isNotEmpty()) add("v1")
            if (verification.v2Verified) add("v2")
            if (verification.v3Verified) add("v3")
            if (verification.v4Verified) add("v4")
        }.ifEmpty { detectSignatureSchemes(apkPath, sigFiles.isNotEmpty()) }

        val certHashes = verification.certificates.map { it.sha256 }.distinct()

        if (!verification.verified) {
            if (schemes.isEmpty()) {
                findings += ScanFinding(
                    id = "APK_UNSIGNED",
                    title = "APK appears unsigned",
                    description = "No valid v1, v2, v3, or v4 APK signature detected.",
                    severity = Severity.CRITICAL,
                    category = "Code Signing",
                    location = fileName,
                    remediation = "Sign the release APK using apksigner with APK Signature Scheme v2/v3."
                )
            } else {
                findings += ScanFinding(
                    id = "APK_SIGNATURE_INVALID",
                    title = "APK signature verification failed",
                    description = verification.errors.joinToString("; ").ifBlank { "apksig reported invalid signature" },
                    severity = Severity.CRITICAL,
                    category = "Code Signing",
                    location = fileName,
                    remediation = "Re-sign the APK cleanly after all archive modifications."
                )
            }
        } else if ("v2" !in schemes && "v3" !in schemes && "v4" !in schemes) {
            findings += ScanFinding(
                id = "APK_V1_SIGNATURE_ONLY",
                title = "APK uses legacy v1 signature only",
                description = "APK does not include v2 or v3 whole-file signature protection.",
                severity = Severity.MEDIUM,
                category = "Code Signing",
                location = fileName,
                remediation = "Enable APK Signature Scheme v2 and v3 in signing configuration."
            )
        }

        manifestSummary?.let { summary ->
            findings += ManifestFindingsEvaluator.evaluate(summary, "$fileName!/AndroidManifest.xml")
        }

        for (offending in libraries.offendingLibraries) {
            findings += ScanFinding(
                id = "APK_OFFENDING_LIBRARY",
                title = "Offending library detected: ${offending.name}",
                description = offending.offendingReason ?: "Flagged third-party SDK",
                severity = Severity.LOW,
                category = "Libraries & Anti-Features",
                location = fileName
            )
        }

        if (dexCount == 0) {
            findings += ScanFinding(
                id = "APK_NO_DEX",
                title = "No DEX bytecode found",
                description = "APK contains zero classes*.dex files.",
                severity = Severity.LOW,
                category = "APK Structure",
                location = fileName
            )
        }

        val apkSummary = ApkSummary(
            fileName = fileName,
            sizeBytes = fileBytesSize,
            sha256 = sha256,
            dexCount = dexCount,
            nativeAbis = abis.toList(),
            signatureSchemes = schemes,
            signatureFiles = sigFiles.toList(),
            certificateSha256 = certHashes,
            signatureVerification = verification,
            entryCount = entryCount
        )

        return ApkInspectionResult(
            apkSummary = apkSummary,
            manifestSummary = manifestSummary,
            libraries = libraries,
            findings = findings
        )
    }

    private fun verifyWithApksig(apkPath: Path, minSdk: Int?): SignatureVerification {
        return runCatching {
            val builder = ApkVerifier.Builder(apkPath.toFile())
            if (minSdk != null && minSdk > 0) {
                builder.setMinCheckedPlatformVersion(minSdk)
            }
            val result = builder.build().verify()
            val certs = result.signerCertificates.map { cert -> toCertificateInfo(cert) }
            val errors = result.errors.map { it.toString() }
            val warnings = result.warnings.map { it.toString() }
            SignatureVerification(
                verified = result.isVerified,
                v1Verified = result.isVerifiedUsingV1Scheme,
                v2Verified = result.isVerifiedUsingV2Scheme,
                v3Verified = result.isVerifiedUsingV3Scheme,
                v4Verified = result.isVerifiedUsingV4Scheme,
                certificates = certs,
                errors = errors,
                warnings = warnings
            )
        }.getOrElse { err ->
            SignatureVerification(
                verified = false,
                errors = listOf(err.message ?: err::class.simpleName ?: "apksig failure")
            )
        }
    }

    private fun toCertificateInfo(cert: X509Certificate): CertificateInfo {
        val pubKey = cert.publicKey
        val bitSize = when (pubKey) {
            is RSAPublicKey -> pubKey.modulus.bitLength()
            is ECPublicKey -> pubKey.params?.order?.bitLength()
            is DSAPublicKey -> pubKey.params?.p?.bitLength()
            else -> null
        }
        val notBefore = ISO_LOCAL_DATE_TIME.format(cert.notBefore.toInstant().atOffset(ZoneOffset.UTC).toLocalDateTime())
        val notAfter = ISO_LOCAL_DATE_TIME.format(cert.notAfter.toInstant().atOffset(ZoneOffset.UTC).toLocalDateTime())
        return CertificateInfo(
            keyAlgorithm = cert.sigAlgName,
            subject = cert.subjectX500Principal.name,
            issuer = cert.issuerX500Principal.name,
            notBeforeIso = notBefore,
            notAfterIso = notAfter,
            sha256 = sha256Hex(cert.encoded),
            publicKeyAlgorithm = pubKey.algorithm,
            publicKeySizeBits = bitSize
        )
    }

    private fun extractManifestSummary(
        root: XmlNode,
        resourceTable: ArscDecoder.ResourceTable?
    ): ManifestSummary {
        val packageName = root.attr("package")
        val versionCode = root.attr("versionCode")
        val versionName = root.attr("versionName")

        val usesSdk = root.findChildren("uses-sdk").firstOrNull()
        val minSdk = usesSdk?.attr("minSdkVersion")?.toIntOrNull()
        val targetSdk = usesSdk?.attr("targetSdkVersion")?.toIntOrNull()

        val permissions = root.findChildren("uses-permission")
            .mapNotNull { it.attr("name") }
            .distinct()
            .sorted()

        val dangerousPermissions = permissions.filter {
            it in ManifestFindingsEvaluator.dangerousPermissionNames
        }

        val appNode = root.findChildren("application").firstOrNull()
        val rawLabel = appNode?.attr("label")
        val appName = resourceTable?.resolveString(rawLabel)
            ?: rawLabel?.takeUnless { it.startsWith("@0x") }

        val debuggable = appNode?.attr("debuggable")?.toBooleanStrictOrNull()
        val allowBackup = appNode?.attr("allowBackup")?.toBooleanStrictOrNull()
        val usesCleartext = appNode?.attr("usesCleartextTraffic")?.toBooleanStrictOrNull()
        val testOnly = appNode?.attr("testOnly")?.toBooleanStrictOrNull()
        val requestLegacyStorage = appNode?.attr("requestLegacyExternalStorage")?.toBooleanStrictOrNull()
        val networkConfig = appNode?.attr("networkSecurityConfig")

        val dangerousFlags = ManifestFindingsEvaluator.collectDangerousFlags(
            debuggable = debuggable,
            usesCleartextTraffic = usesCleartext,
            testOnly = testOnly,
            requestLegacyExternalStorage = requestLegacyStorage
        )

        val exported = mutableListOf<ExportedComponent>()
        val dangerousIntentFilters = mutableListOf<String>()
        val componentTags = listOf("activity", "activity-alias", "service", "receiver", "provider")
        for (tag in componentTags) {
            for (node in appNode?.findChildren(tag).orEmpty()) {
                val compName = node.attr("name") ?: continue
                val explicitExported = node.attr("exported")?.toBooleanStrictOrNull()
                val intentFilters = node.findChildren("intent-filter")
                val hasIntentFilter = intentFilters.isNotEmpty()

                val actions = intentFilters.flatMap { f ->
                    f.findChildren("action").mapNotNull { it.attr("name") }
                }
                val categories = intentFilters.flatMap { f ->
                    f.findChildren("category").mapNotNull { it.attr("name") }
                }
                val schemes = intentFilters.flatMap { f ->
                    f.findChildren("data").mapNotNull { it.attr("scheme") }
                }
                dangerousIntentFilters += ManifestFindingsEvaluator.collectDangerousIntentFilter(
                    componentName = compName,
                    actions = actions,
                    schemes = schemes
                )

                val isExported = explicitExported ?: hasIntentFilter
                if (!isExported) continue

                val typeLabel = if ((tag == "activity" || tag == "activity-alias") &&
                    ManifestFindingsEvaluator.isLauncherComponent(actions, categories)
                ) {
                    "activity-launcher"
                } else {
                    tag
                }

                exported += ExportedComponent(
                    type = typeLabel,
                    name = compName,
                    permission = node.attr("permission"),
                    hasIntentFilter = hasIntentFilter
                )
            }
        }

        return ManifestSummary(
            appName = appName,
            packageName = packageName,
            versionCode = versionCode,
            versionName = versionName,
            minSdk = minSdk,
            targetSdk = targetSdk,
            permissions = permissions,
            dangerousPermissions = dangerousPermissions,
            permissionDetails = PermissionCatalog.describeAll(permissions),
            dangerousPermissionDetails = PermissionCatalog.describeAll(dangerousPermissions),
            dangerousFlags = dangerousFlags,
            dangerousIntentFilters = dangerousIntentFilters.distinct(),
            debuggable = debuggable,
            allowBackup = allowBackup,
            usesCleartextTraffic = usesCleartext,
            testOnly = testOnly,
            requestLegacyExternalStorage = requestLegacyStorage,
            networkSecurityConfig = networkConfig,
            exportedComponents = exported
        )
    }

    private fun detectSignatureSchemes(apkPath: Path, hasV1: Boolean): List<String> {
        val schemes = mutableListOf<String>()
        if (hasV1) schemes += "v1"

        runCatching {
            RandomAccessFile(apkPath.toFile(), "r").use { raf ->
                val len = raf.length()
                if (len < 22) return@use
                val searchWindow = minOf(len, 65_557L).toInt()
                val tail = ByteArray(searchWindow)
                raf.seek(len - searchWindow)
                raf.readFully(tail)

                val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
                var eocdIdx = -1
                for (i in (searchWindow - 22) downTo 0) {
                    if (buf.getInt(i) == EOCD_MAGIC) {
                        val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
                        if (i + 22 + commentLen == searchWindow) {
                            eocdIdx = i
                            break
                        }
                    }
                }
                if (eocdIdx < 0) return@use

                val cdOffset = buf.getInt(eocdIdx + 16).toLong() and 0xFFFFFFFFL
                if (cdOffset < 24L || cdOffset > len) return@use

                val magicBuf = ByteArray(16)
                raf.seek(cdOffset - 16)
                raf.readFully(magicBuf)
                if (!magicBuf.contentEquals(APK_SIG_BLOCK_MAGIC)) return@use

                val sizeFooter = ByteArray(8)
                raf.seek(cdOffset - 24)
                raf.readFully(sizeFooter)
                val blockSize = ByteBuffer.wrap(sizeFooter).order(ByteOrder.LITTLE_ENDIAN).long
                val blockStart = cdOffset - 8 - blockSize
                if (blockStart < 0 || blockSize < 24 || blockSize > 16 * 1024 * 1024) return@use

                var pos = blockStart + 8
                val pairsEnd = cdOffset - 24
                val headerBuf = ByteArray(12)
                while (pos + 12 <= pairsEnd) {
                    raf.seek(pos)
                    raf.readFully(headerBuf)
                    val pairBuf = ByteBuffer.wrap(headerBuf).order(ByteOrder.LITTLE_ENDIAN)
                    val entryLen = pairBuf.long
                    val entryId = pairBuf.int
                    if (entryLen < 4 || pos + 8 + entryLen > pairsEnd) break

                    when (entryId) {
                        APK_SIG_V2_ID -> if ("v2" !in schemes) schemes += "v2"
                        APK_SIG_V3_ID -> if ("v3" !in schemes) schemes += "v3"
                        APK_SIG_V31_ID -> if ("v3.1" !in schemes) schemes += "v3.1"
                    }
                    pos += 8 + entryLen
                }
            }
        }
        return schemes
    }

    private fun sha256File(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        Files.newInputStream(path).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
