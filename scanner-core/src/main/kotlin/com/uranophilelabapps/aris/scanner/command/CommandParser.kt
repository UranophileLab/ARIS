/*
 * ARIS — Automated Repository & APK Security Inspector
 * Copyright (C) 2026 UranophileLab
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.uranophilelabapps.aris.scanner.command

sealed interface ArisCommand {
    data class Scan(val target: String) : ArisCommand
    data object Help : ArisCommand
    data class Unknown(val rawCommand: String) : ArisCommand
}

/**
 * Parses slash/CLI/mention commands such as:
 * - `/aris scan <apprepo>`
 * - `./aris scan <apprepo>`
 * - `./aris scan<apprepo>`
 * - `@aris scan <apprepo>`
 * - `/aris help`
 */
object CommandParser {
    private val prefixRegex = Regex(
        pattern = """^\s*(?:/aris|\./aris|@aris)\b(.*)$""",
        options = setOf(RegexOption.IGNORE_CASE, RegexOption.MULTILINE)
    )

    fun parse(text: String): ArisCommand? {
        for (line in text.lineSequence()) {
            val match = prefixRegex.matchEntire(line.trim()) ?: continue
            val rest = match.groupValues[1].trim()
            if (rest.isEmpty() || rest.equals("help", ignoreCase = true)) {
                return ArisCommand.Help
            }

            val tokens = tokenize(rest)
            if (tokens.isEmpty()) return ArisCommand.Help

            val action = tokens[0]
            if (action.equals("scan", ignoreCase = true)) {
                val target = tokens.getOrNull(1)?.trim()?.trim('"', '\'', '<', '>')
                return if (!target.isNullOrBlank()) {
                    ArisCommand.Scan(target)
                } else {
                    ArisCommand.Unknown("scan (missing <apprepo> argument)")
                }
            }

            if (action.startsWith("scan", ignoreCase = true) && action.length > 4) {
                val attachedTarget = action.substring(4).trim(':', '=', ' ', '"', '\'', '<', '>')
                if (attachedTarget.isNotBlank()) {
                    return ArisCommand.Scan(attachedTarget)
                }
            }

            return ArisCommand.Unknown(rest)
        }
        return null
    }

    private fun tokenize(input: String): List<String> {
        val result = mutableListOf<String>()
        val current = StringBuilder()
        var quote: Char? = null

        for (ch in input) {
            when {
                quote != null -> {
                    if (ch == quote) {
                        quote = null
                    } else {
                        current.append(ch)
                    }
                }
                ch == '"' || ch == '\'' -> quote = ch
                ch.isWhitespace() -> {
                    if (current.isNotEmpty()) {
                        result.add(current.toString())
                        current.clear()
                    }
                }
                else -> current.append(ch)
            }
        }
        if (current.isNotEmpty()) {
            result.add(current.toString())
        }
        return result
    }
}
