/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.manifest

import com.uranophilelabapps.aris.scanner.model.ManifestSummary
import com.uranophilelabapps.aris.scanner.model.ScanFinding
import com.uranophilelabapps.aris.scanner.model.Severity

object ManifestFindingsEvaluator {
    val dangerousPermissionNames = setOf(
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO"
    )

    private val highRiskIntentActions = setOf(
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.NEW_OUTGOING_CALL",
        "android.provider.Telephony.SMS_RECEIVED",
        "android.provider.Telephony.WAP_PUSH_RECEIVED",
        "android.intent.action.PACKAGE_ADDED",
        "android.intent.action.PACKAGE_REPLACED",
        "android.intent.action.USER_PRESENT"
    )

    fun collectDangerousFlags(
        debuggable: Boolean?,
        usesCleartextTraffic: Boolean?,
        testOnly: Boolean?,
        requestLegacyExternalStorage: Boolean?
    ): List<String> = buildList {
        if (debuggable == true) add("android:debuggable=\"true\"")
        if (usesCleartextTraffic == true) add("android:usesCleartextTraffic=\"true\"")
        if (testOnly == true) add("android:testOnly=\"true\"")
        if (requestLegacyExternalStorage == true) add("android:requestLegacyExternalStorage=\"true\"")
    }

    fun collectDangerousIntentFilter(
        componentName: String,
        actions: List<String>,
        schemes: List<String>
    ): List<String> = buildList {
        for (action in actions) {
            if (action in highRiskIntentActions) {
                add("$componentName ($action)")
            }
        }
        if ("android.intent.action.VIEW" in actions && "http" in schemes) {
            add("$componentName (cleartext http:// deep link)")
        }
    }

    fun evaluate(summary: ManifestSummary, location: String): List<ScanFinding> {
        val findings = mutableListOf<ScanFinding>()

        if (summary.debuggable == true) {
            findings += ScanFinding(
                id = "MANIFEST_DEBUGGABLE",
                title = "Application is debuggable",
                description = "android:debuggable=\"true\" allows debugger attachment and arbitrary code/data inspection.",
                severity = Severity.CRITICAL,
                category = "Manifest",
                location = location,
                remediation = "Remove android:debuggable=\"true\" from AndroidManifest.xml and rely on debug buildType only."
            )
        }

        if (summary.usesCleartextTraffic == true) {
            findings += ScanFinding(
                id = "MANIFEST_CLEARTEXT_TRAFFIC",
                title = "Cleartext network traffic permitted",
                description = "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP connections vulnerable to MITM interception.",
                severity = Severity.HIGH,
                category = "Network Security",
                location = location,
                remediation = "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS via Network Security Config."
            )
        }

        if (summary.allowBackup == true) {
            findings += ScanFinding(
                id = "MANIFEST_ALLOW_BACKUP",
                title = "Application backup is enabled",
                description = "android:allowBackup=\"true\" enables adb/cloud backup extraction of app private data unless restricted.",
                severity = Severity.MEDIUM,
                category = "Data Protection",
                location = location,
                remediation = "Set android:allowBackup=\"false\" or define explicit dataExtractionRules / fullBackupContent."
            )
        }

        summary.targetSdk?.let { target ->
            if (target in 1 until 33) {
                findings += ScanFinding(
                    id = "MANIFEST_OUTDATED_TARGET_SDK",
                    title = "Outdated targetSdkVersion ($target)",
                    description = "Targeting API level $target misses modern Android platform security protections.",
                    severity = Severity.MEDIUM,
                    category = "Manifest",
                    location = location,
                    remediation = "Update targetSdk to API 34+ after testing behavioral changes."
                )
            }
        }

        val unprotectedExported = summary.exportedComponents.filter {
            it.permission.isNullOrBlank() && it.type != "activity-launcher"
        }
        if (unprotectedExported.isNotEmpty()) {
            val preview = unprotectedExported.take(5).joinToString(", ") { "${it.type}:${it.name}" }
            findings += ScanFinding(
                id = "MANIFEST_EXPORTED_NO_PERMISSION",
                title = "${unprotectedExported.size} exported component(s) without permission guard",
                description = "Exported components without android:permission may be invoked by third-party apps: $preview",
                severity = Severity.MEDIUM,
                category = "IPC Security",
                location = location,
                remediation = "Set android:exported=\"false\" if internal, or enforce a signature/runtime android:permission."
            )
        }

        if ("android.permission.REQUEST_INSTALL_PACKAGES" in summary.permissions) {
            findings += ScanFinding(
                id = "MANIFEST_REQUEST_INSTALL_PACKAGES",
                title = "App requests package installation permission",
                description = "REQUEST_INSTALL_PACKAGES allows initiating APK installs and is heavily restricted on Google Play.",
                severity = Severity.HIGH,
                category = "Permissions",
                location = location,
                remediation = "Remove REQUEST_INSTALL_PACKAGES unless the app is an authorized package installer."
            )
        }

        if ("android.permission.MANAGE_EXTERNAL_STORAGE" in summary.permissions) {
            findings += ScanFinding(
                id = "MANIFEST_MANAGE_EXTERNAL_STORAGE",
                title = "Broad storage access requested",
                description = "MANAGE_EXTERNAL_STORAGE grants broad read/write access to shared external storage.",
                severity = Severity.MEDIUM,
                category = "Permissions",
                location = location,
                remediation = "Use scoped storage / Storage Access Framework instead when possible."
            )
        }

        if (summary.dangerousPermissions.isNotEmpty()) {
            findings += ScanFinding(
                id = "MANIFEST_DANGEROUS_PERMISSIONS",
                title = "${summary.dangerousPermissions.size} dangerous runtime permission(s) declared",
                description = summary.dangerousPermissions.joinToString(", "),
                severity = Severity.INFO,
                category = "Permissions",
                location = location
            )
        }

        return findings
    }

    fun isLauncherComponent(actions: List<String>, categories: List<String>): Boolean {
        return "android.intent.action.MAIN" in actions &&
            "android.intent.category.LAUNCHER" in categories
    }
}
