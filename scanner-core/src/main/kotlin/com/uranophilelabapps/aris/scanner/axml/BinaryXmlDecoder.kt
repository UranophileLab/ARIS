/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.axml

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class XmlAttribute(
    val namespace: String?,
    val name: String,
    val value: String,
    val resourceId: Int? = null
)

data class XmlNode(
    val name: String,
    val namespace: String? = null,
    val attributes: List<XmlAttribute> = emptyList(),
    val children: MutableList<XmlNode> = mutableListOf()
) {
    fun attr(name: String): String? =
        attributes.firstOrNull { it.name == name }?.value

    fun findChildren(tagName: String): List<XmlNode> =
        children.filter { it.name == tagName }
}

/**
 * Pure-Kotlin decoder for Android compiled Binary XML (AXML) found inside APK archives.
 */
object BinaryXmlDecoder {
    private const val CHUNK_AXML_FILE = 0x0003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_RESOURCE_MAP = 0x0180
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val CHUNK_END_ELEMENT = 0x0103

    private const val FLAG_UTF8 = 0x00000100

    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_FLOAT = 0x04
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    fun decode(bytes: ByteArray): XmlNode {
        require(bytes.size >= 8) { "AXML payload too small (${bytes.size} bytes)" }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val fileType = buf.short.toInt() and 0xFFFF
        require(fileType == CHUNK_AXML_FILE) {
            "Unexpected AXML header type: 0x${fileType.toString(16)}"
        }
        /* headerSize = */ buf.short
        val fileSize = buf.int.coerceAtMost(bytes.size)

        var strings: List<String> = emptyList()
        var resourceIds = IntArray(0)
        val stack = ArrayDeque<XmlNode>()
        var root: XmlNode? = null

        var offset = 8
        while (offset + 8 <= fileSize) {
            buf.position(offset)
            val chunkType = buf.short.toInt() and 0xFFFF
            val headerSize = buf.short.toInt() and 0xFFFF
            val chunkSize = buf.int
            if (chunkSize <= 0 || offset + chunkSize > fileSize) break

            when (chunkType) {
                CHUNK_STRING_POOL -> {
                    strings = parseStringPool(bytes, offset, headerSize, chunkSize)
                }

                CHUNK_RESOURCE_MAP -> {
                    val count = (chunkSize - headerSize) / 4
                    resourceIds = IntArray(count) { idx ->
                        buf.getInt(offset + headerSize + idx * 4)
                    }
                }

                CHUNK_START_ELEMENT -> {
                    val bodyOffset = offset + headerSize
                    if (bodyOffset + 20 <= offset + chunkSize) {
                        val nsIdx = buf.getInt(bodyOffset)
                        val nameIdx = buf.getInt(bodyOffset + 4)
                        val attrStart = buf.getShort(bodyOffset + 8).toInt() and 0xFFFF
                        val attrSize = buf.getShort(bodyOffset + 10).toInt() and 0xFFFF
                        val attrCount = buf.getShort(bodyOffset + 12).toInt() and 0xFFFF

                        val tagName = strings.getOrNull(nameIdx).orEmpty()
                        val tagNs = strings.getOrNull(nsIdx)?.takeIf { it.isNotEmpty() }

                        val attrs = mutableListOf<XmlAttribute>()
                        val attrsBase = bodyOffset + attrStart
                        for (i in 0 until attrCount) {
                            val attrOff = attrsBase + i * attrSize
                            if (attrOff + 20 > offset + chunkSize) break

                            val aNsIdx = buf.getInt(attrOff)
                            val aNameIdx = buf.getInt(attrOff + 4)
                            val rawValueIdx = buf.getInt(attrOff + 8)
                            val dataType = buf.get(attrOff + 15).toInt() and 0xFF
                            val data = buf.getInt(attrOff + 16)

                            val attrName = strings.getOrNull(aNameIdx).orEmpty()
                            val attrNs = strings.getOrNull(aNsIdx)?.takeIf { it.isNotEmpty() }
                            val resId = resourceIds.getOrNull(aNameIdx)

                            val attrValue = when (dataType) {
                                TYPE_STRING -> strings.getOrNull(rawValueIdx)
                                    ?: strings.getOrNull(data)
                                    ?: data.toString()

                                TYPE_INT_BOOLEAN -> (data != 0).toString()
                                TYPE_INT_DEC -> data.toString()
                                TYPE_INT_HEX -> "0x${data.toUInt().toString(16)}"
                                TYPE_FLOAT -> java.lang.Float.intBitsToFloat(data).toString()
                                TYPE_REFERENCE -> "@0x${data.toUInt().toString(16)}"
                                else -> strings.getOrNull(rawValueIdx) ?: data.toString()
                            }

                            if (attrName.isNotEmpty()) {
                                attrs += XmlAttribute(
                                    namespace = attrNs,
                                    name = attrName,
                                    value = attrValue,
                                    resourceId = resId
                                )
                            }
                        }

                        val node = XmlNode(
                            name = tagName,
                            namespace = tagNs,
                            attributes = attrs
                        )
                        if (stack.isEmpty()) {
                            root = node
                        } else {
                            stack.last().children.add(node)
                        }
                        stack.addLast(node)
                    }
                }

                CHUNK_END_ELEMENT -> {
                    if (stack.isNotEmpty()) {
                        stack.removeLast()
                    }
                }
            }

            offset += chunkSize
        }

        return root ?: error("No XML elements decoded from AXML payload")
    }

    private fun parseStringPool(
        bytes: ByteArray,
        chunkOffset: Int,
        headerSize: Int,
        chunkSize: Int
    ): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(chunkOffset + 8)
        val flags = buf.getInt(chunkOffset + 16)
        val stringsStart = buf.getInt(chunkOffset + 20)
        val isUtf8 = (flags and FLAG_UTF8) != 0

        val offsetsBase = chunkOffset + headerSize
        val dataBase = chunkOffset + stringsStart
        val chunkEnd = chunkOffset + chunkSize

        return List(stringCount) { index ->
            val strRelOffset = buf.getInt(offsetsBase + index * 4)
            var pos = dataBase + strRelOffset
            if (pos < dataBase || pos >= chunkEnd) return@List ""

            if (isUtf8) {
                // UTF-16 length (1 or 2 bytes)
                val firstCharLen = bytes[pos].toInt() and 0xFF
                pos += if ((firstCharLen and 0x80) != 0) 2 else 1
                if (pos >= chunkEnd) return@List ""

                // UTF-8 byte length (1 or 2 bytes)
                val byteLenHead = bytes[pos].toInt() and 0xFF
                val byteLen = if ((byteLenHead and 0x80) != 0) {
                    if (pos + 1 >= chunkEnd) return@List ""
                    val low = bytes[pos + 1].toInt() and 0xFF
                    pos += 2
                    ((byteLenHead and 0x7F) shl 8) or low
                } else {
                    pos += 1
                    byteLenHead
                }
                val safeLen = byteLen.coerceIn(0, chunkEnd - pos)
                String(bytes, pos, safeLen, Charsets.UTF_8)
            } else {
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
