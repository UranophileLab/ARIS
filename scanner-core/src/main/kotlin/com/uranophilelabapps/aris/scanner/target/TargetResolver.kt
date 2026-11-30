/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.target

import com.uranophilelabapps.aris.scanner.model.TargetKind
import java.io.Closeable
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.io.path.exists
import kotlin.io.path.extension
import kotlin.io.path.isDirectory
import kotlin.io.path.isRegularFile

data class ResolvedTarget(
    val displayTarget: String,
    val kind: TargetKind,
    val path: Path,
    val branch: String? = null,
    val commitHash: String? = null,
    private val cleanupDir: Path? = null
) : Closeable {
    override fun close() {
        cleanupDir?.let { dir ->
            runCatching { dir.toFile().deleteRecursively() }
        }
    }
}

object TargetResolver {
    private val githubShorthandRegex = Regex("""^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$""")
    private const val MAX_APK_BYTES = 200L * 1024L * 1024L

    private val httpClient: HttpClient by lazy {
        HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL)
            .connectTimeout(Duration.ofSeconds(20))
            .build()
    }

    fun resolve(rawTarget: String): ResolvedTarget {
        val target = rawTarget.trim()
        require(target.isNotEmpty()) { "Scan target must not be blank" }

        // 1. Check local filesystem path first
        val localPath = runCatching { Paths.get(target).toAbsolutePath().normalize() }.getOrNull()
        if (localPath != null && localPath.exists()) {
            return when {
                localPath.isDirectory() -> ResolvedTarget(
                    displayTarget = target,
                    kind = TargetKind.LOCAL_DIRECTORY,
                    path = localPath,
                    branch = readGitMeta(localPath, "rev-parse", "--abbrev-ref", "HEAD"),
                    commitHash = readGitMeta(localPath, "rev-parse", "--short", "HEAD")
                )

                localPath.isRegularFile() && localPath.extension.equals("apk", ignoreCase = true) -> ResolvedTarget(
                    displayTarget = target,
                    kind = TargetKind.APK_FILE,
                    path = localPath
                )

                localPath.isRegularFile() -> ResolvedTarget(
                    displayTarget = target,
                    kind = TargetKind.LOCAL_DIRECTORY,
                    path = localPath.parent
                )

                else -> error("Unsupported local target: $target")
            }
        }

        // 2. HTTP/HTTPS URL
        if (target.startsWith("http://", ignoreCase = true) || target.startsWith("https://", ignoreCase = true)) {
            val uri = URI.create(target)
            val pathPart = uri.path.orEmpty().lowercase()
            return if (pathPart.endsWith(".apk")) {
                downloadApk(target, uri)
            } else {
                cloneGitRepo(normalizeGitUrl(target), target)
            }
        }

        // 3. SSH / git@ URL
        if (target.startsWith("ssh://", ignoreCase = true) ||
            target.startsWith("git@", ignoreCase = true) ||
            target.endsWith(".git", ignoreCase = true)
        ) {
            return cloneGitRepo(target, target)
        }

        // 4. GitHub owner/repo shorthand (e.g., "google/iosched")
        if (githubShorthandRegex.matches(target)) {
            val url = "https://github.com/$target.git"
            return cloneGitRepo(url, "https://github.com/$target")
        }

        // 5. Host/owner/repo without scheme (e.g., "github.com/owner/repo")
        if (target.startsWith("github.com/", ignoreCase = true) ||
            target.startsWith("codeberg.org/", ignoreCase = true) ||
            target.startsWith("gitlab.com/", ignoreCase = true)
        ) {
            val url = normalizeGitUrl("https://$target")
            return cloneGitRepo(url, "https://$target")
        }

        error("Target '$target' does not exist locally and is not a recognized repository or APK URL")
    }

    private fun normalizeGitUrl(url: String): String {
        val trimmed = url.trimEnd('/')
        val uri = runCatching { URI.create(trimmed) }.getOrNull() ?: return trimmed
        val host = uri.host?.lowercase().orEmpty()
        val segments = uri.path.trim('/').split('/').filter { it.isNotEmpty() }
        return if ((host == "github.com" || host == "codeberg.org" || host == "gitlab.com") &&
            segments.size >= 2 &&
            !trimmed.endsWith(".git")
        ) {
            "https://$host/${segments[0]}/${segments[1]}.git"
        } else {
            trimmed
        }
    }

    private fun downloadApk(displayTarget: String, uri: URI): ResolvedTarget {
        val tempDir = Files.createTempDirectory("aris-apk-")
        return try {
            val fileName = uri.path.substringAfterLast('/').ifBlank { "downloaded.apk" }
            val dest = tempDir.resolve(fileName)

            val request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMinutes(2))
                .header("User-Agent", "ARIS-Scanner/1.0")
                .GET()
                .build()

            try {
                val response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream())
                if (response.statusCode() !in 200..299) {
                    error("Failed to download APK from $displayTarget (HTTP ${response.statusCode()})")
                }

                response.body().use { input ->
                    Files.newOutputStream(dest).use { output ->
                        val buffer = ByteArray(8192)
                        var total = 0L
                        while (true) {
                            val n = input.read(buffer)
                            if (n <= 0) break
                            total += n
                            if (total > MAX_APK_BYTES) {
                                error("APK download exceeded ${MAX_APK_BYTES / (1024 * 1024)} MB safety limit")
                            }
                            output.write(buffer, 0, n)
                        }
                    }
                }
            } catch (httpErr: Exception) {
                if (!downloadWithCurlFallback(displayTarget, dest)) {
                    throw httpErr
                }
            }

            ResolvedTarget(
                displayTarget = displayTarget,
                kind = TargetKind.APK_URL,
                path = dest,
                cleanupDir = tempDir
            )
        } catch (t: Throwable) {
            runCatching { tempDir.toFile().deleteRecursively() }
            throw t
        }
    }

    private fun downloadWithCurlFallback(url: String, dest: Path): Boolean {
        return runCatching {
            val process = ProcessBuilder(
                "curl", "-fsSL", "--max-time", "120", "--max-filesize", MAX_APK_BYTES.toString(),
                "-A", "ARIS-Scanner/1.0", "-o", dest.toString(), url
            )
                .redirectErrorStream(true)
                .start()
            val finished = process.waitFor(125, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return@runCatching false
            }
            process.exitValue() == 0 && Files.exists(dest) && Files.size(dest) > 0
        }.getOrDefault(false)
    }

    private fun cloneGitRepo(cloneUrl: String, displayTarget: String): ResolvedTarget {
        val tempDir = Files.createTempDirectory("aris-repo-")
        val repoDir = tempDir.resolve("repo")
        return try {
            val process = ProcessBuilder(
                "git", "clone", "--depth", "1", "--single-branch", cloneUrl, repoDir.toString()
            )
                .redirectErrorStream(true)
                .start()

            val output = process.inputStream.bufferedReader().readText()
            val finished = process.waitFor(120, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                error("git clone timed out after 120s for $cloneUrl")
            }
            if (process.exitValue() != 0) {
                error("git clone failed (${process.exitValue()}) for $cloneUrl: ${output.take(400)}")
            }

            ResolvedTarget(
                displayTarget = displayTarget,
                kind = TargetKind.GIT_REPOSITORY,
                path = repoDir,
                branch = readGitMeta(repoDir, "rev-parse", "--abbrev-ref", "HEAD"),
                commitHash = readGitMeta(repoDir, "rev-parse", "--short", "HEAD"),
                cleanupDir = tempDir
            )
        } catch (t: Throwable) {
            runCatching { tempDir.toFile().deleteRecursively() }
            throw t
        }
    }

    private fun readGitMeta(repoDir: Path, vararg args: String): String? {
        if (!repoDir.resolve(".git").exists()) return null
        return runCatching {
            val process = ProcessBuilder(listOf("git", "-C", repoDir.toString()) + args)
                .redirectErrorStream(true)
                .start()
            val text = process.inputStream.bufferedReader().readText().trim()
            if (process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0 && text.isNotBlank()) {
                text
            } else {
                null
            }
        }.getOrNull()
    }
}
