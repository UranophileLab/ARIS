/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.repo

import com.uranophilelabapps.aris.scanner.manifest.ManifestFindingsEvaluator
import com.uranophilelabapps.aris.scanner.manifest.PermissionCatalog
import com.uranophilelabapps.aris.scanner.model.ExportedComponent
import com.uranophilelabapps.aris.scanner.model.ManifestSummary
import org.w3c.dom.Element
import java.nio.file.Files
import java.nio.file.Path
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

object ManifestXmlParser {
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"

    fun parse(manifestPath: Path): ManifestSummary {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        }

        val doc = Files.newInputStream(manifestPath).use { input ->
            factory.newDocumentBuilder().parse(input)
        }
        val root = doc.documentElement

        val packageName = root.getAttribute("package").takeIf { it.isNotBlank() }
        val versionCode = androidAttr(root, "versionCode")
        val versionName = androidAttr(root, "versionName")

        val usesSdk = childElements(root, "uses-sdk").firstOrNull()
        val minSdk = usesSdk?.let { androidAttr(it, "minSdkVersion")?.toIntOrNull() }
        val targetSdk = usesSdk?.let { androidAttr(it, "targetSdkVersion")?.toIntOrNull() }

        val permissions = childElements(root, "uses-permission")
            .mapNotNull { androidAttr(it, "name") }
            .distinct()
            .sorted()

        val dangerousPermissions = permissions.filter {
            it in ManifestFindingsEvaluator.dangerousPermissionNames
        }

        val appElement = childElements(root, "application").firstOrNull()
        val rawLabel = appElement?.let { androidAttr(it, "label") }
        val appName = resolveStringResource(manifestPath, rawLabel) ?: rawLabel

        val debuggable = appElement?.let { androidAttr(it, "debuggable")?.toBooleanStrictOrNull() }
        val allowBackup = appElement?.let { androidAttr(it, "allowBackup")?.toBooleanStrictOrNull() }
        val usesCleartext = appElement?.let { androidAttr(it, "usesCleartextTraffic")?.toBooleanStrictOrNull() }
        val testOnly = appElement?.let { androidAttr(it, "testOnly")?.toBooleanStrictOrNull() }
        val requestLegacyStorage = appElement?.let { androidAttr(it, "requestLegacyExternalStorage")?.toBooleanStrictOrNull() }
        val networkConfig = appElement?.let { androidAttr(it, "networkSecurityConfig") }

        val dangerousFlags = ManifestFindingsEvaluator.collectDangerousFlags(
            debuggable = debuggable,
            usesCleartextTraffic = usesCleartext,
            testOnly = testOnly,
            requestLegacyExternalStorage = requestLegacyStorage
        )

        val exportedComponents = mutableListOf<ExportedComponent>()
        val dangerousIntentFilters = mutableListOf<String>()
        val componentTags = listOf("activity", "activity-alias", "service", "receiver", "provider")
        if (appElement != null) {
            for (tag in componentTags) {
                for (comp in childElements(appElement, tag)) {
                    val compName = androidAttr(comp, "name") ?: continue
                    val explicitExported = androidAttr(comp, "exported")?.toBooleanStrictOrNull()
                    val filters = childElements(comp, "intent-filter")
                    val hasIntentFilter = filters.isNotEmpty()

                    val actions = filters.flatMap { f ->
                        childElements(f, "action").mapNotNull { androidAttr(it, "name") }
                    }
                    val categories = filters.flatMap { f ->
                        childElements(f, "category").mapNotNull { androidAttr(it, "name") }
                    }
                    val schemes = filters.flatMap { f ->
                        childElements(f, "data").mapNotNull { androidAttr(it, "scheme") }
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

                    exportedComponents += ExportedComponent(
                        type = typeLabel,
                        name = compName,
                        permission = androidAttr(comp, "permission"),
                        hasIntentFilter = hasIntentFilter
                    )
                }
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
            exportedComponents = exportedComponents
        )
    }

    private fun resolveStringResource(manifestPath: Path, rawValue: String?): String? {
        if (rawValue.isNullOrBlank() || !rawValue.startsWith("@string/")) return null
        val key = rawValue.removePrefix("@string/").trim()
        val stringsFile = manifestPath.parent?.resolve("res/values/strings.xml") ?: return null
        if (!Files.exists(stringsFile)) return null

        return runCatching {
            val factory = DocumentBuilderFactory.newInstance().apply {
                setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            }
            val doc = Files.newInputStream(stringsFile).use { factory.newDocumentBuilder().parse(it) }
            val nodes = doc.getElementsByTagName("string")
            for (i in 0 until nodes.length) {
                val el = nodes.item(i) as? Element ?: continue
                if (el.getAttribute("name") == key) {
                    return@runCatching el.textContent?.trim()?.takeIf { it.isNotEmpty() }
                }
            }
            null
        }.getOrNull()
    }

    private fun androidAttr(element: Element, localName: String): String? {
        val byNs = element.getAttributeNS(ANDROID_NS, localName)
        if (byNs.isNotBlank()) return byNs
        val prefixed = element.getAttribute("android:$localName")
        if (prefixed.isNotBlank()) return prefixed
        val bare = element.getAttribute(localName)
        return bare.takeIf { it.isNotBlank() }
    }

    private fun childElements(parent: Element, tagName: String): List<Element> {
        val nodes = parent.childNodes
        val result = mutableListOf<Element>()
        for (i in 0 until nodes.length) {
            val node = nodes.item(i)
            if (node is Element && node.tagName == tagName) {
                result += node
            }
        }
        return result
    }
}
