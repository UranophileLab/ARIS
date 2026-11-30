/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.libs

import com.uranophilelabapps.aris.scanner.model.DetectedLibrary
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

data class LibraryDetectionResult(
    val detectedLibraries: List<DetectedLibrary>,
    val offendingLibraries: List<DetectedLibrary>,
    val antiFeatures: List<String>
)

object LibraryDetector {
    private data class SignatureRule(
        val name: String,
        val category: String,
        val dexPrefixes: List<String> = emptyList(),
        val metaInfMarkers: List<String> = emptyList(),
        val depMarkers: List<String> = emptyList(),
        val offendingReason: String? = null,
        val antiFeature: String? = null
    )

    private val standardNamespaces = listOf(
        "android/", "androidx/", "java/", "javax/", "kotlin/", "kotlinx/",
        "dalvik/", "sun/", "com/sun/", "org/intellij/", "org/jetbrains/",
        "org/xml/", "org/w3c/", "org/json/", "org/apache/http/", "junit/"
    )

    private val rules = listOf(
        // Jetpack / AndroidX / UI
        SignatureRule(
            name = "Material Components",
            category = "UI Component",
            dexPrefixes = listOf("Lcom/google/android/material/"),
            metaInfMarkers = listOf("com.google.android.material_material"),
            depMarkers = listOf("com.google.android.material:material")
        ),
        SignatureRule(
            name = "AndroidX AppCompat",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/appcompat/"),
            metaInfMarkers = listOf("androidx.appcompat_appcompat"),
            depMarkers = listOf("androidx.appcompat:appcompat")
        ),
        SignatureRule(
            name = "AndroidX Activity",
            category = "Development Framework",
            dexPrefixes = listOf("Landroidx/activity/"),
            metaInfMarkers = listOf("androidx.activity_activity"),
            depMarkers = listOf("androidx.activity:activity")
        ),
        SignatureRule(
            name = "AndroidX Fragment",
            category = "Development Framework",
            dexPrefixes = listOf("Landroidx/fragment/"),
            metaInfMarkers = listOf("androidx.fragment_fragment"),
            depMarkers = listOf("androidx.fragment:fragment")
        ),
        SignatureRule(
            name = "ConstraintLayout",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/constraintlayout/"),
            metaInfMarkers = listOf("androidx.constraintlayout_"),
            depMarkers = listOf("androidx.constraintlayout:")
        ),
        SignatureRule(
            name = "CoordinatorLayout",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/coordinatorlayout/"),
            metaInfMarkers = listOf("androidx.coordinatorlayout_"),
            depMarkers = listOf("androidx.coordinatorlayout:")
        ),
        SignatureRule(
            name = "DrawerLayout",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/drawerlayout/"),
            metaInfMarkers = listOf("androidx.drawerlayout_"),
            depMarkers = listOf("androidx.drawerlayout:")
        ),
        SignatureRule(
            name = "SwipeRefreshLayout",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/swiperefreshlayout/"),
            metaInfMarkers = listOf("androidx.swiperefreshlayout_"),
            depMarkers = listOf("androidx.swiperefreshlayout:")
        ),
        SignatureRule(
            name = "ViewPager2",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/viewpager2/"),
            metaInfMarkers = listOf("androidx.viewpager2_"),
            depMarkers = listOf("androidx.viewpager2:")
        ),
        SignatureRule(
            name = "Android Emoji2 Compat",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/emoji2/"),
            metaInfMarkers = listOf("androidx.emoji2_"),
            depMarkers = listOf("androidx.emoji2:")
        ),
        SignatureRule(
            name = "Android Jetpack VersionedParcelable",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/versionedparcelable/"),
            metaInfMarkers = listOf("androidx.versionedparcelable_"),
            depMarkers = listOf("androidx.versionedparcelable:")
        ),
        SignatureRule(
            name = "Android Support v4",
            category = "Development Framework",
            dexPrefixes = listOf("Landroidx/legacy/v4/", "Landroid/support/v4/", "Landroidx/localbroadcastmanager/", "Landroidx/media/"),
            metaInfMarkers = listOf("androidx.legacy_legacy-support", "androidx.media_media"),
            depMarkers = listOf("androidx.legacy:legacy-support", "com.android.support:support-v4")
        ),
        SignatureRule(
            name = "Androidx Core",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/core/"),
            metaInfMarkers = listOf("androidx.core_core"),
            depMarkers = listOf("androidx.core:core")
        ),
        SignatureRule(
            name = "Androidx Graphics",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/graphics/", "Landroidx/compose/ui/graphics/"),
            metaInfMarkers = listOf("androidx.graphics_", "androidx.compose.ui_ui-graphics"),
            depMarkers = listOf("androidx.graphics:", "androidx.compose.ui:ui-graphics")
        ),
        SignatureRule(
            name = "Compose Destinations",
            category = "Utility",
            dexPrefixes = listOf("Lcom/ramcosta/composedestinations/"),
            metaInfMarkers = listOf("compose-destinations"),
            depMarkers = listOf("io.github.raamcosta.compose-destinations")
        ),
        SignatureRule(
            name = "Jetpack Compose",
            category = "Development Framework",
            dexPrefixes = listOf("Landroidx/compose/runtime/", "Landroidx/compose/ui/", "Landroidx/compose/material3/", "Landroidx/compose/material/"),
            metaInfMarkers = listOf("androidx.compose.runtime_runtime", "androidx.compose.ui_ui", "androidx.compose.material3_material3"),
            depMarkers = listOf("androidx.compose.")
        ),
        SignatureRule(
            name = "Jetpack WindowManager Library",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/window/"),
            metaInfMarkers = listOf("androidx.window_window"),
            depMarkers = listOf("androidx.window:")
        ),
        SignatureRule(
            name = "Kotlin Coroutines",
            category = "Concurrency",
            dexPrefixes = listOf("Lkotlinx/coroutines/"),
            metaInfMarkers = listOf("kotlinx_kotlinx-coroutines", "kotlinx-coroutines", "kotlinx_coroutines"),
            depMarkers = listOf("org.jetbrains.kotlinx:kotlinx-coroutines")
        ),
        SignatureRule(
            name = "Kotlin serialization",
            category = "Utility",
            dexPrefixes = listOf("Lkotlinx/serialization/"),
            metaInfMarkers = listOf("kotlinx-serialization", "kotlinx_kotlinx-serialization"),
            depMarkers = listOf("org.jetbrains.kotlinx:kotlinx-serialization")
        ),
        SignatureRule(
            name = "Lifecycle",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/lifecycle/"),
            metaInfMarkers = listOf("androidx.lifecycle_"),
            depMarkers = listOf("androidx.lifecycle:")
        ),
        SignatureRule(
            name = "OkHttp",
            category = "Networking",
            dexPrefixes = listOf("Lokhttp3/"),
            metaInfMarkers = listOf("okhttp"),
            depMarkers = listOf("com.squareup.okhttp3:")
        ),
        SignatureRule(
            name = "Okio",
            category = "I/O & Networking",
            dexPrefixes = listOf("Lokio/"),
            metaInfMarkers = listOf("okio"),
            depMarkers = listOf("com.squareup.okio:")
        ),
        SignatureRule(
            name = "Retrofit",
            category = "Networking",
            dexPrefixes = listOf("Lretrofit2/"),
            metaInfMarkers = listOf("retrofit"),
            depMarkers = listOf("com.squareup.retrofit2:")
        ),
        SignatureRule(
            name = "Preference",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/preference/"),
            metaInfMarkers = listOf("androidx.preference_"),
            depMarkers = listOf("androidx.preference:")
        ),
        SignatureRule(
            name = "ProfileInstaller",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/profileinstaller/"),
            metaInfMarkers = listOf("androidx.profileinstaller_"),
            depMarkers = listOf("androidx.profileinstaller:")
        ),
        SignatureRule(
            name = "Recyclerview",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/recyclerview/"),
            metaInfMarkers = listOf("androidx.recyclerview_"),
            depMarkers = listOf("androidx.recyclerview:")
        ),
        SignatureRule(
            name = "Room",
            category = "Database",
            dexPrefixes = listOf("Landroidx/room/"),
            metaInfMarkers = listOf("androidx.room_"),
            depMarkers = listOf("androidx.room:")
        ),
        SignatureRule(
            name = "SQLite",
            category = "Database",
            dexPrefixes = listOf("Landroidx/sqlite/"),
            metaInfMarkers = listOf("androidx.sqlite_"),
            depMarkers = listOf("androidx.sqlite:")
        ),
        SignatureRule(
            name = "Startup",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/startup/"),
            metaInfMarkers = listOf("androidx.startup_"),
            depMarkers = listOf("androidx.startup:")
        ),
        SignatureRule(
            name = "Navigation",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/navigation/", "Landroidx/navigation3/"),
            metaInfMarkers = listOf("androidx.navigation_"),
            depMarkers = listOf("androidx.navigation:")
        ),
        SignatureRule(
            name = "WorkManager",
            category = "Background Processing",
            dexPrefixes = listOf("Landroidx/work/"),
            metaInfMarkers = listOf("androidx.work_"),
            depMarkers = listOf("androidx.work:")
        ),
        SignatureRule(
            name = "DataStore",
            category = "Storage",
            dexPrefixes = listOf("Landroidx/datastore/"),
            metaInfMarkers = listOf("androidx.datastore_"),
            depMarkers = listOf("androidx.datastore:")
        ),
        SignatureRule(
            name = "Security Crypto",
            category = "Security",
            dexPrefixes = listOf("Landroidx/security/crypto/"),
            metaInfMarkers = listOf("androidx.security_"),
            depMarkers = listOf("androidx.security:")
        ),
        SignatureRule(
            name = "SplashScreen",
            category = "UI Component",
            dexPrefixes = listOf("Landroidx/core/splashscreen/"),
            metaInfMarkers = listOf("androidx.core_core-splashscreen"),
            depMarkers = listOf("androidx.core:core-splashscreen")
        ),
        SignatureRule(
            name = "Paging",
            category = "Utility",
            dexPrefixes = listOf("Landroidx/paging/"),
            metaInfMarkers = listOf("androidx.paging_"),
            depMarkers = listOf("androidx.paging:")
        ),
        SignatureRule(
            name = "Media3 / ExoPlayer",
            category = "Media",
            dexPrefixes = listOf("Landroidx/media3/", "Lcom/google/android/exoplayer2/"),
            metaInfMarkers = listOf("androidx.media3_"),
            depMarkers = listOf("androidx.media3:")
        ),
        SignatureRule(
            name = "Coil",
            category = "UI Component",
            dexPrefixes = listOf("Lcoil/", "Lcoil3/"),
            metaInfMarkers = listOf("coil"),
            depMarkers = listOf("io.coil-kt")
        ),
        SignatureRule(
            name = "Glide",
            category = "UI Component",
            dexPrefixes = listOf("Lcom/bumptech/glide/"),
            depMarkers = listOf("com.github.bumptech.glide:")
        ),
        SignatureRule(
            name = "Ktor",
            category = "Networking",
            dexPrefixes = listOf("Lio/ktor/"),
            metaInfMarkers = listOf("ktor"),
            depMarkers = listOf("io.ktor:")
        ),
        SignatureRule(
            name = "Hilt / Dagger",
            category = "Development Framework",
            dexPrefixes = listOf("Ldagger/hilt/", "Ldagger/internal/"),
            metaInfMarkers = listOf("androidx.hilt_", "hilt-android"),
            depMarkers = listOf("com.google.dagger:hilt")
        ),
        SignatureRule(
            name = "Koin",
            category = "Development Framework",
            dexPrefixes = listOf("Lorg/koin/"),
            depMarkers = listOf("io.insert-koin:")
        ),
        SignatureRule(
            name = "Biometric",
            category = "Security",
            dexPrefixes = listOf("Landroidx/biometric/"),
            metaInfMarkers = listOf("androidx.biometric_"),
            depMarkers = listOf("androidx.biometric:")
        ),
        SignatureRule(
            name = "Gson",
            category = "Serialization",
            dexPrefixes = listOf("Lcom/google/gson/"),
            depMarkers = listOf("com.google.code.gson:gson")
        ),
        SignatureRule(
            name = "Moshi",
            category = "Serialization",
            dexPrefixes = listOf("Lcom/squareup/moshi/"),
            depMarkers = listOf("com.squareup.moshi:")
        ),
        SignatureRule(
            name = "Google libphonenumber",
            category = "Utility",
            dexPrefixes = listOf("Lcom/google/i18n/phonenumbers/", "Lio/michaelrocks/libphonenumber/"),
            depMarkers = listOf("com.googlecode.libphonenumber:", "io.michaelrocks:libphonenumber-android")
        ),
        SignatureRule(
            name = "ZXing",
            category = "Utility",
            dexPrefixes = listOf("Lcom/google/zxing/"),
            depMarkers = listOf("com.google.zxing:")
        ),
        SignatureRule(
            name = "Lottie",
            category = "UI Component",
            dexPrefixes = listOf("Lcom/airbnb/lottie/"),
            depMarkers = listOf("com.airbnb.android:lottie")
        ),
        SignatureRule(
            name = "EventBus",
            category = "Utility",
            dexPrefixes = listOf("Lorg/greenrobot/eventbus/"),
            depMarkers = listOf("org.greenrobot:eventbus")
        ),
        SignatureRule(
            name = "Joda-Time",
            category = "Utility",
            dexPrefixes = listOf("Lorg/joda/time/"),
            depMarkers = listOf("joda-time:joda-time", "net.danlew:android.joda")
        ),
        SignatureRule(
            name = "Timber",
            category = "Logging",
            dexPrefixes = listOf("Ltimber/log/"),
            depMarkers = listOf("com.jakewharton.timber:timber")
        ),
        // Offending / Tracker / Ads / Non-Free SDKs
        SignatureRule(
            name = "Google AdMob",
            category = "Advertising",
            dexPrefixes = listOf("Lcom/google/android/gms/ads/"),
            depMarkers = listOf("com.google.android.gms:play-services-ads"),
            offendingReason = "Embedded advertising SDK",
            antiFeature = "Ads"
        ),
        SignatureRule(
            name = "Firebase Analytics",
            category = "Analytics / Tracking",
            dexPrefixes = listOf("Lcom/google/firebase/analytics/", "Lcom/google/android/gms/measurement/"),
            depMarkers = listOf("com.google.firebase:firebase-analytics", "play-services-measurement"),
            offendingReason = "Telemetry & user analytics tracking SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "Firebase Crashlytics",
            category = "Crash Reporting",
            dexPrefixes = listOf("Lcom/google/firebase/crashlytics/"),
            depMarkers = listOf("com.google.firebase:firebase-crashlytics"),
            offendingReason = "Proprietary crash telemetry SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "Facebook SDK",
            category = "Analytics / Tracking",
            dexPrefixes = listOf("Lcom/facebook/appevents/", "Lcom/facebook/ads/"),
            depMarkers = listOf("com.facebook.android:"),
            offendingReason = "Meta analytics / advertising tracker SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "AppsFlyer",
            category = "Analytics / Tracking",
            dexPrefixes = listOf("Lcom/appsflyer/"),
            depMarkers = listOf("com.appsflyer:"),
            offendingReason = "Attribution tracking SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "Adjust",
            category = "Analytics / Tracking",
            dexPrefixes = listOf("Lcom/adjust/sdk/"),
            depMarkers = listOf("com.adjust.sdk:"),
            offendingReason = "Attribution tracking SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "OneSignal",
            category = "Analytics / Push",
            dexPrefixes = listOf("Lcom/onesignal/"),
            depMarkers = listOf("com.onesignal:"),
            offendingReason = "Third-party push & behavioral tracking SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "Sentry",
            category = "Crash Reporting",
            dexPrefixes = listOf("Lio/sentry/"),
            depMarkers = listOf("io.sentry:"),
            offendingReason = "External crash/telemetry reporting SDK",
            antiFeature = "Tracking"
        ),
        SignatureRule(
            name = "Google Play Services",
            category = "Proprietary Dependency",
            dexPrefixes = listOf("Lcom/google/android/gms/common/"),
            depMarkers = listOf("com.google.android.gms:play-services-"),
            offendingReason = "Depends on proprietary Google Play Services",
            antiFeature = "NonFreeDep"
        )
    )

    fun detectFromApk(zip: ZipFile, appPackageName: String? = null): LibraryDetectionResult {
        val metaInfVersions = mutableMapOf<String, String?>()
        val dexTypeDescriptors = mutableSetOf<String>()

        val entries = zip.entries()
        while (entries.hasMoreElements()) {
            val entry = entries.nextElement()
            val name = entry.name

            if (name.startsWith("META-INF/") && name.endsWith(".version")) {
                val base = name.removePrefix("META-INF/").removeSuffix(".version")
                val version = runCatching {
                    zip.getInputStream(entry).bufferedReader().readText().trim()
                        .takeIf { it.isNotEmpty() && it.length <= 32 && !it.contains(' ') && !it.contains("task", ignoreCase = true) }
                }.getOrNull()
                metaInfVersions[base] = version
            } else if (name.startsWith("META-INF/services/")) {
                metaInfVersions[name] = null
            } else if (name.matches(Regex("""^classes\d*\.dex$"""))) {
                runCatching {
                    zip.getInputStream(entry).use { input ->
                        extractDexTypeDescriptors(input.readBytes(), dexTypeDescriptors)
                    }
                }
            }
        }

        val detected = mutableListOf<DetectedLibrary>()
        val offending = mutableListOf<DetectedLibrary>()
        val antiFeatures = sortedSetOf<String>()
        val consumedMetaKeys = mutableSetOf<String>()
        val matchedDexPrefixes = mutableListOf<String>()

        for (rule in rules) {
            var matchedVersion: String? = null
            var matchedByMeta = false
            var matchedPrefix: String? = null

            if (rule.metaInfMarkers.isNotEmpty()) {
                for ((metaName, ver) in metaInfVersions) {
                    if (rule.metaInfMarkers.any { marker -> metaName.contains(marker, ignoreCase = true) }) {
                        matchedByMeta = true
                        consumedMetaKeys += metaName
                        if (matchedVersion == null && ver != null) matchedVersion = ver
                    }
                }
            }

            if (rule.dexPrefixes.isNotEmpty()) {
                val hit = rule.dexPrefixes.firstOrNull { prefix ->
                    dexTypeDescriptors.any { desc -> desc.startsWith(prefix) }
                }
                if (hit != null) {
                    matchedPrefix = hit
                    matchedDexPrefixes += rule.dexPrefixes
                }
            }

            if (matchedByMeta || matchedPrefix != null) {
                val cleanPrefix = (matchedPrefix ?: rule.dexPrefixes.firstOrNull())
                    ?.removePrefix("L")
                    ?.trimEnd('/')
                    ?.replace('/', '.')
                val source = when {
                    matchedByMeta && matchedPrefix != null -> "META-INF + DEX"
                    matchedByMeta -> "META-INF"
                    else -> "DEX"
                }
                val lib = DetectedLibrary(
                    name = rule.name,
                    category = rule.category,
                    version = matchedVersion,
                    packagePrefix = cleanPrefix,
                    source = source,
                    offendingReason = rule.offendingReason
                )
                if (rule.offendingReason != null) {
                    offending += lib
                    rule.antiFeature?.let { antiFeatures += it }
                } else {
                    detected += lib
                }
            }
        }

        // Surface any remaining META-INF/*.version artifacts not covered by named rules
        val seenNames = detected.map { it.name.lowercase() }.toMutableSet()
        for ((metaName, ver) in metaInfVersions.toSortedMap()) {
            if (metaName in consumedMetaKeys || metaName.startsWith("META-INF/services/")) continue
            val display = metaName.replace('_', ':')
            if (seenNames.add(display.lowercase())) {
                detected += DetectedLibrary(
                    name = display,
                    category = if (metaName.startsWith("androidx.")) "AndroidX / Jetpack" else "Third-Party Artifact",
                    version = ver,
                    packagePrefix = metaName.substringBefore('_'),
                    source = "META-INF"
                )
            }
        }

        // Discover additional uncategorized third-party package roots in DEX
        val appPkgPrefix = appPackageName
            ?.split('.')
            ?.take(2)
            ?.joinToString("/")
            ?.let { "$it/" }

        val unknownThirdPartyRoots = linkedMapOf<String, Int>()
        for (desc in dexTypeDescriptors) {
            if (!desc.startsWith("L")) continue
            val rawPath = desc.substring(1)
            if (standardNamespaces.any { rawPath.startsWith(it) }) continue
            if (appPkgPrefix != null && rawPath.startsWith(appPkgPrefix)) continue
            if (matchedDexPrefixes.any { desc.startsWith(it) }) continue

            val segments = rawPath.split('/')
            if (segments.size < 3) continue
            // Group at 3 segments (e.g., com/goodwy/commons or com/alexstyl/contactstore)
            val rootKey = segments.take(3).joinToString(".")
            unknownThirdPartyRoots[rootKey] = (unknownThirdPartyRoots[rootKey] ?: 0) + 1
        }

        for ((pkgRoot, classCount) in unknownThirdPartyRoots.entries.sortedByDescending { it.value }.take(25)) {
            if (classCount < 3) continue
            if (seenNames.add(pkgRoot.lowercase())) {
                detected += DetectedLibrary(
                    name = pkgRoot,
                    category = "Third-Party Package ($classCount classes)",
                    packagePrefix = pkgRoot,
                    source = "DEX"
                )
            }
        }

        return LibraryDetectionResult(
            detectedLibraries = detected.sortedBy { it.name.lowercase() },
            offendingLibraries = offending.sortedBy { it.name.lowercase() },
            antiFeatures = antiFeatures.toList()
        )
    }

    fun detectFromDependencies(dependencies: List<String>): LibraryDetectionResult {
        val detected = mutableListOf<DetectedLibrary>()
        val offending = mutableListOf<DetectedLibrary>()
        val antiFeatures = sortedSetOf<String>()

        for (rule in rules) {
            if (rule.depMarkers.isEmpty()) continue
            val matchedDep = dependencies.firstOrNull { dep ->
                rule.depMarkers.any { marker -> dep.contains(marker, ignoreCase = true) }
            }
            if (matchedDep != null) {
                val version = matchedDep.split(':').getOrNull(2)?.takeIf { it.isNotBlank() }
                val lib = DetectedLibrary(
                    name = rule.name,
                    category = rule.category,
                    version = version,
                    packagePrefix = matchedDep.substringBeforeLast(':'),
                    source = "Gradle",
                    offendingReason = rule.offendingReason
                )
                if (rule.offendingReason != null) {
                    offending += lib
                    rule.antiFeature?.let { antiFeatures += it }
                } else {
                    detected += lib
                }
            }
        }

        return LibraryDetectionResult(
            detectedLibraries = detected.sortedBy { it.name.lowercase() },
            offendingLibraries = offending.sortedBy { it.name.lowercase() },
            antiFeatures = antiFeatures.toList()
        )
    }

    private fun extractDexTypeDescriptors(bytes: ByteArray, out: MutableSet<String>) {
        if (bytes.size < 112) return
        if (bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() || bytes[2] != 'x'.code.toByte()) return

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)

        if (stringIdsSize <= 0 || typeIdsSize <= 0) return
        if (stringIdsOff < 0 || typeIdsOff < 0) return
        if (typeIdsOff.toLong() + typeIdsSize.toLong() * 4 > bytes.size) return

        for (i in 0 until typeIdsSize) {
            val strIdx = buf.getInt(typeIdsOff + i * 4)
            if (strIdx < 0 || strIdx >= stringIdsSize) continue
            val strIdEntryOff = stringIdsOff + strIdx * 4
            if (strIdEntryOff + 4 > bytes.size) continue
            val strDataOff = buf.getInt(strIdEntryOff)
            if (strDataOff <= 0 || strDataOff >= bytes.size) continue

            val descriptor = readMutf8String(bytes, strDataOff) ?: continue
            if (descriptor.startsWith("L")) {
                out += descriptor
            }
        }
    }

    private fun readMutf8String(bytes: ByteArray, offset: Int): String? {
        var pos = offset
        while (pos < bytes.size) {
            val b = bytes[pos++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
        }
        val start = pos
        while (pos < bytes.size && bytes[pos] != 0.toByte()) {
            pos++
        }
        if (pos <= start) return null
        return String(bytes, start, pos - start, Charsets.UTF_8)
    }
}
