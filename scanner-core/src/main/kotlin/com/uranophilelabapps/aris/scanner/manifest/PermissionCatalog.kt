/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.manifest

import com.uranophilelabapps.aris.scanner.model.PermissionDetail

object PermissionCatalog {
    private data class Entry(
        val protectionLevel: String,
        val category: String,
        val description: String
    )

    private val entries: Map<String, Entry> = mapOf(
        // Dangerous / Runtime Permissions
        "android.permission.READ_CALENDAR" to Entry("DANGEROUS", "Calendar", "Allows reading the user's calendar events."),
        "android.permission.WRITE_CALENDAR" to Entry("DANGEROUS", "Calendar", "Allows creating, modifying, or deleting calendar events."),
        "android.permission.CAMERA" to Entry("DANGEROUS", "Camera", "Allows taking photos and recording video using the device camera."),
        "android.permission.READ_CONTACTS" to Entry("DANGEROUS", "Contacts", "Allows reading the user's address book and contacts data."),
        "android.permission.WRITE_CONTACTS" to Entry("DANGEROUS", "Contacts", "Allows modifying or deleting the user's contacts."),
        "android.permission.GET_ACCOUNTS" to Entry("DANGEROUS", "Accounts & Contacts", "Allows accessing the list of accounts registered on the device."),
        "android.permission.ACCESS_FINE_LOCATION" to Entry("DANGEROUS", "Location", "Allows accessing precise GPS/Wi-Fi/cell location."),
        "android.permission.ACCESS_COARSE_LOCATION" to Entry("DANGEROUS", "Location", "Allows accessing approximate network-based location."),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to Entry("DANGEROUS", "Location", "Allows accessing location while the app is running in the background."),
        "android.permission.RECORD_AUDIO" to Entry("DANGEROUS", "Microphone", "Allows recording audio from the microphone."),
        "android.permission.READ_PHONE_STATE" to Entry("DANGEROUS", "Phone", "Allows reading phone state, carrier/network info, and active call status."),
        "android.permission.READ_PHONE_NUMBERS" to Entry("DANGEROUS", "Phone", "Allows reading the device's phone numbers."),
        "android.permission.CALL_PHONE" to Entry("DANGEROUS", "Phone", "Allows initiating phone calls without user confirmation via the system dialer."),
        "android.permission.ANSWER_PHONE_CALLS" to Entry("DANGEROUS", "Phone", "Allows programmatically answering incoming phone calls."),
        "android.permission.ADD_VOICEMAIL" to Entry("DANGEROUS", "Phone", "Allows adding voicemails into the system."),
        "android.permission.USE_SIP" to Entry("DANGEROUS", "Phone", "Allows using SIP internet calling service."),
        "android.permission.ACCEPT_HANDOVER" to Entry("DANGEROUS", "Phone", "Allows continuing a call started in another app."),
        "android.permission.READ_CALL_LOG" to Entry("DANGEROUS", "Call Log", "Allows reading the user's incoming, outgoing, and missed call history."),
        "android.permission.WRITE_CALL_LOG" to Entry("DANGEROUS", "Call Log", "Allows modifying or deleting entries in the user's call log."),
        "android.permission.PROCESS_OUTGOING_CALLS" to Entry("DANGEROUS", "Call Log", "Allows inspecting, redirecting, or aborting outgoing calls (deprecated)."),
        "android.permission.SEND_SMS" to Entry("DANGEROUS", "SMS", "Allows sending SMS messages, which may incur carrier charges."),
        "android.permission.RECEIVE_SMS" to Entry("DANGEROUS", "SMS", "Allows receiving and reading incoming SMS messages."),
        "android.permission.READ_SMS" to Entry("DANGEROUS", "SMS", "Allows reading stored SMS messages."),
        "android.permission.RECEIVE_MMS" to Entry("DANGEROUS", "SMS", "Allows monitoring incoming MMS messages."),
        "android.permission.RECEIVE_WAP_PUSH" to Entry("DANGEROUS", "SMS", "Allows monitoring incoming WAP push messages."),
        "android.permission.READ_EXTERNAL_STORAGE" to Entry("DANGEROUS", "Storage", "Allows reading files from shared external storage."),
        "android.permission.WRITE_EXTERNAL_STORAGE" to Entry("DANGEROUS", "Storage", "Allows writing files to shared external storage."),
        "android.permission.READ_MEDIA_IMAGES" to Entry("DANGEROUS", "Media", "Allows reading image files from external storage."),
        "android.permission.READ_MEDIA_VIDEO" to Entry("DANGEROUS", "Media", "Allows reading video files from external storage."),
        "android.permission.READ_MEDIA_AUDIO" to Entry("DANGEROUS", "Media", "Allows reading audio files from external storage."),
        "android.permission.POST_NOTIFICATIONS" to Entry("DANGEROUS", "Notifications", "Allows posting notifications on Android 13+."),
        "android.permission.BLUETOOTH_CONNECT" to Entry("DANGEROUS", "Bluetooth", "Allows connecting to paired Bluetooth devices (Android 12+)."),
        "android.permission.BLUETOOTH_SCAN" to Entry("DANGEROUS", "Bluetooth", "Allows discovering and pairing nearby Bluetooth devices (Android 12+)."),
        "android.permission.BLUETOOTH_ADVERTISE" to Entry("DANGEROUS", "Bluetooth", "Allows advertising to nearby Bluetooth devices (Android 12+)."),
        "android.permission.BODY_SENSORS" to Entry("DANGEROUS", "Sensors", "Allows accessing data from body/health sensors."),
        "android.permission.ACTIVITY_RECOGNITION" to Entry("DANGEROUS", "Activity", "Allows recognizing physical activity such as walking or driving."),

        // Special / Elevated AppOp Permissions
        "android.permission.SYSTEM_ALERT_WINDOW" to Entry("SPECIAL", "Display Overlay", "Allows drawing UI overlays on top of other apps (requires special user approval)."),
        "android.permission.MANAGE_EXTERNAL_STORAGE" to Entry("SPECIAL", "Storage", "Allows broad all-files read/write access across shared storage."),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Entry("SPECIAL", "Package Install", "Allows requesting installation of APK packages."),
        "android.permission.WRITE_SETTINGS" to Entry("SPECIAL", "System Settings", "Allows modifying global system settings."),
        "android.permission.SCHEDULE_EXACT_ALARM" to Entry("SPECIAL", "Alarms", "Allows scheduling exact time-critical alarms."),
        "android.permission.USE_EXACT_ALARM" to Entry("SPECIAL", "Alarms", "Allows using exact alarms without explicit user toggle (restricted categories)."),
        "android.permission.USE_FULL_SCREEN_INTENT" to Entry("NORMAL / SPECIAL", "Notifications", "Allows launching full-screen activities (e.g. incoming call UI) from high-priority notifications."),
        "android.permission.PACKAGE_USAGE_STATS" to Entry("SPECIAL", "Usage Stats", "Allows collecting component usage statistics across other apps."),

        // Normal & Common Platform Permissions
        "android.permission.INTERNET" to Entry("NORMAL", "Network", "Allows opening network sockets for internet access."),
        "android.permission.ACCESS_NETWORK_STATE" to Entry("NORMAL", "Network", "Allows viewing information about active network connections."),
        "android.permission.ACCESS_WIFI_STATE" to Entry("NORMAL", "Network", "Allows viewing information about Wi-Fi networks."),
        "android.permission.CHANGE_WIFI_STATE" to Entry("NORMAL", "Network", "Allows changing Wi-Fi connectivity state."),
        "android.permission.CHANGE_NETWORK_STATE" to Entry("NORMAL", "Network", "Allows changing network connectivity state."),
        "android.permission.BLUETOOTH" to Entry("NORMAL", "Bluetooth", "Allows connecting to paired Bluetooth devices (legacy API <31)."),
        "android.permission.BLUETOOTH_ADMIN" to Entry("NORMAL", "Bluetooth", "Allows discovering and pairing Bluetooth devices (legacy API <31)."),
        "android.permission.NFC" to Entry("NORMAL", "NFC", "Allows performing I/O operations over NFC."),
        "android.permission.VIBRATE" to Entry("NORMAL", "Hardware", "Allows controlling the device vibrator."),
        "android.permission.WAKE_LOCK" to Entry("NORMAL", "Power", "Allows keeping the processor awake or screen dimmed."),
        "android.permission.RECEIVE_BOOT_COMPLETED" to Entry("NORMAL", "Lifecycle", "Allows receiving a broadcast after the system finishes booting."),
        "android.permission.FOREGROUND_SERVICE" to Entry("NORMAL", "Background", "Allows running foreground services with a persistent notification."),
        "android.permission.FOREGROUND_SERVICE_PHONE_CALL" to Entry("NORMAL", "Background / Phone", "Allows running a foreground service typed for active phone calls (Android 14+)."),
        "android.permission.FOREGROUND_SERVICE_MICROPHONE" to Entry("NORMAL", "Background / Audio", "Allows running a foreground service typed for microphone capture (Android 14+)."),
        "android.permission.FOREGROUND_SERVICE_LOCATION" to Entry("NORMAL", "Background / Location", "Allows running a foreground service typed for location updates (Android 14+)."),
        "android.permission.FOREGROUND_SERVICE_DATA_SYNC" to Entry("NORMAL", "Background", "Allows running a foreground service typed for data synchronization (Android 14+)."),
        "android.permission.USE_BIOMETRIC" to Entry("NORMAL", "Security", "Allows authenticating users with device biometric hardware."),
        "android.permission.USE_FINGERPRINT" to Entry("NORMAL", "Security", "Allows using legacy fingerprint hardware (deprecated in favor of USE_BIOMETRIC)."),
        "android.permission.QUERY_ALL_PACKAGES" to Entry("NORMAL / RESTRICTED", "Package Visibility", "Allows querying all installed applications on the device (Google Play restricted)."),
        "android.permission.MODIFY_AUDIO_SETTINGS" to Entry("NORMAL", "Audio", "Allows modifying global audio settings such as volume and routing."),
        "android.permission.DISABLE_KEYGUARD" to Entry("NORMAL", "Lockscreen", "Allows disabling the keyguard if unsecured."),
        "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" to Entry("NORMAL", "Power", "Allows prompting the user to exempt the app from Doze battery optimizations.")
    )

    fun describe(permission: String): PermissionDetail {
        val shortName = permission.substringAfterLast('.')
        entries[permission]?.let { entry ->
            return PermissionDetail(
                name = permission,
                shortName = shortName,
                protectionLevel = entry.protectionLevel,
                category = entry.category,
                description = entry.description
            )
        }

        if (permission.endsWith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")) {
            return PermissionDetail(
                name = permission,
                shortName = shortName,
                protectionLevel = "SIGNATURE",
                category = "Internal IPC",
                description = "Auto-generated AndroidX signature permission restricting non-exported dynamic broadcast receivers."
            )
        }

        if (permission.startsWith("android.permission.FOREGROUND_SERVICE_")) {
            val svcType = permission.removePrefix("android.permission.FOREGROUND_SERVICE_").lowercase().replace('_', ' ')
            return PermissionDetail(
                name = permission,
                shortName = shortName,
                protectionLevel = "NORMAL",
                category = "Background",
                description = "Allows running a foreground service typed for $svcType (Android 14+)."
            )
        }

        return PermissionDetail(
            name = permission,
            shortName = shortName,
            protectionLevel = "CUSTOM",
            category = "Custom / App-Defined",
            description = "Custom or vendor-specific permission ($permission)."
        )
    }

    fun describeAll(permissions: List<String>): List<PermissionDetail> =
        permissions.map { describe(it) }
}
