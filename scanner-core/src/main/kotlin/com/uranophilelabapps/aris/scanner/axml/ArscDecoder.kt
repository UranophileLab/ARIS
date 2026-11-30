/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.axml

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin decoder for Android compiled `resources.arsc` (`RES_TABLE_TYPE`)
 * focused on resolving `@0x7f......` resource references such as `android:label`.
 */
object ArscDecoder {
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201

    private const val FLAG_UTF8 = 0x00000100
    private const val ENTRY_FLAG_COMPLEX = 0x0001
    private const val ENTRY_FLAG_COMPACT = 0x0008
    private const val TYPE_FLAG_SPARSE = 0x01
    private const val NO_ENTRY = -1

    private const val VALUE_TYPE_REFERENCE = 0x01
    private const val VALUE_TYPE_STRING = 0x03

    internal data class CandidateValue(
        val valueType: Int,
        val data: Int,
        val score: Int
    )

    class ResourceTable internal constructor(
        private val globalStrings: List<String>,
        private val entriesById: Map<Int, CandidateValue>
    ) {
        fun resolveString(refOrValue: String?): String? {
            if (refOrValue.isNullOrBlank()) return null
            val trimmed = refOrValue.trim()
            if (!trimmed.startsWith("@0x", ignoreCase = true)) {
                return trimmed
            }
            val resId = trimmed.substring(3).toLongOrNull(16)?.toInt() ?: return null
            return resolveById(resId, depth = 0)
        }

        private fun resolveById(resId: Int, depth: Int): String? {
            if (depth > 6) return null
            val candidate = entriesById[resId] ?: return null
            return when (candidate.valueType) {
                VALUE_TYPE_STRING -> globalStrings.getOrNull(candidate.data)?.takeIf { it.isNotEmpty() }
                VALUE_TYPE_REFERENCE -> resolveById(candidate.data, depth + 1)
                else -> null
            }
        }
    }

    fun decode(bytes: ByteArray): ResourceTable {
        if (bytes.size < 12) return ResourceTable(emptyList(), emptyMap())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val rootType = buf.getShort(0).toInt() and 0xFFFF
        if (rootType != RES_TABLE_TYPE) return ResourceTable(emptyList(), emptyMap())
        val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
        val rootSize = buf.getInt(4).coerceAtMost(bytes.size)

        var globalStrings = emptyList<String>()
        val entries = HashMap<Int, CandidateValue>()

        var offset = rootHeaderSize
        while (offset + 8 <= rootSize) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize <= 0 || offset + chunkSize > rootSize) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    if (globalStrings.isEmpty()) {
                        globalStrings = parseStringPool(bytes, offset, headerSize, chunkSize)
                    }
                }

                RES_TABLE_PACKAGE_TYPE -> {
                    parsePackage(bytes, offset, headerSize, chunkSize, entries)
                }
            }
            offset += chunkSize
        }

        return ResourceTable(globalStrings, entries)
    }

    private fun parsePackage(
        bytes: ByteArray,
        pkgOffset: Int,
        pkgHeaderSize: Int,
        pkgSize: Int,
        outEntries: MutableMap<Int, CandidateValue>
    ) {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val pkgId = buf.getInt(pkgOffset + 8) and 0xFF
        val pkgEnd = pkgOffset + pkgSize

        var offset = pkgOffset + pkgHeaderSize
        while (offset + 8 <= pkgEnd) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize <= 0 || offset + chunkSize > pkgEnd) break

            if (chunkType == RES_TABLE_TYPE_TYPE && offset + headerSize <= pkgEnd) {
                parseTypeChunk(bytes, offset, headerSize, chunkSize, pkgId, outEntries)
            }
            offset += chunkSize
        }
    }

    private fun parseTypeChunk(
        bytes: ByteArray,
        chunkOffset: Int,
        headerSize: Int,
        chunkSize: Int,
        pkgId: Int,
        outEntries: MutableMap<Int, CandidateValue>
    ) {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        if (chunkOffset + 24 > chunkOffset + chunkSize) return

        val typeId = buf.get(chunkOffset + 8).toInt() and 0xFF
        val typeFlags = buf.get(chunkOffset + 9).toInt() and 0xFF
        val entryCount = buf.getInt(chunkOffset + 12)
        val entriesStart = buf.getInt(chunkOffset + 16)
        if (entryCount <= 0 || entriesStart <= 0) return

        val configScore = scoreLocaleConfig(bytes, chunkOffset + 20, chunkOffset + headerSize)
        val chunkEnd = chunkOffset + chunkSize
        val indexTableStart = chunkOffset + headerSize
        val dataBase = chunkOffset + entriesStart
        val isSparse = (typeFlags and TYPE_FLAG_SPARSE) != 0

        for (i in 0 until entryCount) {
            val entryIndex: Int
            val entryRelOffset: Int
            if (isSparse) {
                val pos = indexTableStart + i * 4
                if (pos + 4 > dataBase || pos + 4 > chunkEnd) break
                entryIndex = buf.getShort(pos).toInt() and 0xFFFF
                entryRelOffset = (buf.getShort(pos + 2).toInt() and 0xFFFF) * 4
            } else {
                val pos = indexTableStart + i * 4
                if (pos + 4 > dataBase || pos + 4 > chunkEnd) break
                entryIndex = i
                val rawOff = buf.getInt(pos)
                if (rawOff == NO_ENTRY) continue
                entryRelOffset = rawOff
            }

            val entryPos = dataBase + entryRelOffset
            if (entryPos < dataBase || entryPos + 8 > chunkEnd) continue

            val entryFlags = buf.getShort(entryPos + 2).toInt() and 0xFFFF
            if ((entryFlags and ENTRY_FLAG_COMPLEX) != 0) continue

            val valueType: Int
            val data: Int
            if ((entryFlags and ENTRY_FLAG_COMPACT) != 0) {
                // AAPT2 compact entry: [key:u16][flags:u16][data:u32] where type is high byte of flags
                valueType = (entryFlags ushr 8) and 0xFF
                data = buf.getInt(entryPos + 4)
            } else {
                val entrySize = buf.getShort(entryPos).toInt() and 0xFFFF
                val valuePos = entryPos + entrySize
                if (valuePos + 8 > chunkEnd) continue
                valueType = buf.get(valuePos + 3).toInt() and 0xFF
                data = buf.getInt(valuePos + 4)
            }

            if (valueType != VALUE_TYPE_STRING && valueType != VALUE_TYPE_REFERENCE) continue

            val resId = (pkgId shl 24) or (typeId shl 16) or (entryIndex and 0xFFFF)
            val existing = outEntries[resId]
            if (existing == null || configScore > existing.score) {
                outEntries[resId] = CandidateValue(valueType, data, configScore)
            }
        }
    }

    private fun scoreLocaleConfig(bytes: ByteArray, configOffset: Int, limit: Int): Int {
        if (configOffset + 12 > limit) return 1
        val lang0 = bytes[configOffset + 8].toInt() and 0xFF
        val lang1 = bytes[configOffset + 9].toInt() and 0xFF
        val country0 = bytes[configOffset + 10].toInt() and 0xFF
        val country1 = bytes[configOffset + 11].toInt() and 0xFF

        val isDefaultLocale = lang0 == 0 && lang1 == 0 && country0 == 0 && country1 == 0
        val isEnglish = lang0 == 'e'.code && lang1 == 'n'.code
        return when {
            isDefaultLocale -> 100
            isEnglish && country0 == 0 -> 90
            isEnglish -> 80
            else -> 10
        }
    }

    private fun parseStringPool(
        bytes: ByteArray,
        chunkOffset: Int,
        headerSize: Int,
        chunkSize: Int
    ): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(chunkOffset + 8)
        if (stringCount <= 0) return emptyList()
        val flags = buf.getInt(chunkOffset + 16)
        val stringsStart = buf.getInt(chunkOffset + 20)
        val isUtf8 = (flags and FLAG_UTF8) != 0

        val offsetsBase = chunkOffset + headerSize
        val dataBase = chunkOffset + stringsStart
        val chunkEnd = chunkOffset + chunkSize

        return List(stringCount) { index ->
            if (offsetsBase + (index + 1) * 4 > chunkEnd) return@List ""
            val strRelOffset = buf.getInt(offsetsBase + index * 4)
            var pos = dataBase + strRelOffset
            if (pos < dataBase || pos >= chunkEnd) return@List ""

            if (isUtf8) {
                val first = bytes[pos].toInt() and 0xFF
                pos += if ((first and 0x80) != 0) 2 else 1
                if (pos >= chunkEnd) return@List ""

                val byteHead = bytes[pos].toInt() and 0xFF
                val byteLen = if ((byteHead and 0x80) != 0) {
                    if (pos + 1 >= chunkEnd) return@List ""
                    val low = bytes[pos + 1].toInt() and 0xFF
                    pos += 2
                    ((byteHead and 0x7F) shl 8) or low
                } else {
                    pos += 1
                    byteHead
                }
                val safeLen = byteLen.coerceIn(0, chunkEnd - pos)
                String(bytes, pos, safeLen, Charsets.UTF_8)
            } else {
                if (pos + 2 > chunkEnd) return@List ""
                val lenHead = buf.getShort(pos).toInt() and 0xFFFF
                val charLen = if ((lenHead and 0x8000) != 0) {
                    if (pos + 4 > chunkEnd) return@List ""
                    val low = buf.getShort(pos + 2).toInt() and 0xFFFF
                    pos += 4
                    ((lenHead and 0x7FFF) shl 16) or low
                } else {
                    pos += 2
                    lenHead
                }
                val byteLen = (charLen * 2).coerceIn(0, chunkEnd - pos)
                String(bytes, pos, byteLen, Charsets.UTF_16LE)
            }
        }
    }
}
