/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.backend.jobs

import com.uranophilelabapps.aris.scanner.model.ScanReport
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.Serializable
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

@Serializable
enum class JobStatus {
    QUEUED,
    RUNNING,
    COMPLETED,
    FAILED
}

@Serializable
data class ScanJob(
    val id: String,
    val target: String,
    val status: JobStatus,
    val createdAtUtc: String,
    val completedAtUtc: String? = null,
    val report: ScanReport? = null,
    val error: String? = null
)

class ScanJobService(
    maxConcurrentScans: Int = 4,
    private val scanExecutor: suspend (String) -> ScanReport
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val semaphore = Semaphore(maxConcurrentScans)
    private val jobs = ConcurrentHashMap<String, ScanJob>()

    fun submit(
        target: String,
        onCompleted: (suspend (ScanReport) -> Unit)? = null,
        onFailed: (suspend (Throwable) -> Unit)? = null
    ): ScanJob {
        val id = UUID.randomUUID().toString()
        val initial = ScanJob(
            id = id,
            target = target,
            status = JobStatus.QUEUED,
            createdAtUtc = Instant.now().toString()
        )
        jobs[id] = initial

        scope.launch {
            semaphore.withPermit {
                jobs[id] = initial.copy(status = JobStatus.RUNNING)
                runCatching {
                    scanExecutor(target)
                }.onSuccess { report ->
                    jobs[id] = initial.copy(
                        status = JobStatus.COMPLETED,
                        completedAtUtc = Instant.now().toString(),
                        report = report
                    )
                    onCompleted?.invoke(report)
                }.onFailure { err ->
                    jobs[id] = initial.copy(
                        status = JobStatus.FAILED,
                        completedAtUtc = Instant.now().toString(),
                        error = err.message ?: err::class.simpleName ?: "Unknown error"
                    )
                    onFailed?.invoke(err)
                }
            }
        }

        return initial
    }

    fun get(id: String): ScanJob? = jobs[id]
}
