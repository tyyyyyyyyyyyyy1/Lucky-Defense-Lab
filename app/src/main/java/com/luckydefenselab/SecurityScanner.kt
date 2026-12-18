package com.luckydefenselab

import java.io.ByteArrayOutputStream
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Defensive, offline triage only. Findings are indicators for manual review,
 * not proof of an exploitable vulnerability.
 */
object SecurityScanner {
    data class Finding(val severity: String, val title: String, val detail: String)

    fun scan(file: java.io.File): String {
        val findings = mutableListOf<Finding>()
        val paths = mutableListOf<String>()
        val interesting = mutableListOf<String>()
        val endpoints = linkedSetOf<String>()
        val secretHits = linkedSetOf<String>()
        val permissions = linkedSetOf<String>()
        var entries = 0
        var totalBytes = 0L
        var dex = 0
        var native = 0
        var bundles = 0
        var il2cpp = false
        var metadata = false
        var manifestSeen = false
        var cleartext = false
        var debugMarkers = 0

        val urlRegex = Regex("""http://[A-Za-z0-9._:/?&=%+#@-]{6,180}""", RegexOption.IGNORE_CASE)
        val secretRegexes = listOf(
            Regex("""(?i)(api[_-]?key|client[_-]?secret|access[_-]?token|password|private[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9_./+\\=-]{12,}"""),
            Regex("""AIza[0-9A-Za-z_-]{30,}"""),
            Regex("""(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----""")
        )
        val permissionRegex = Regex("""android\.permission\.[A-Z_]+""")

        ZipFile(file).use { zip ->
            val en = zip.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                entries++
                if (e.isDirectory) continue
                totalBytes += e.size.coerceAtLeast(0)
                val n = e.name
                val lower = n.lowercase(Locale.ROOT)
                if (paths.size < 5000) paths.add(n)
                if (lower.endsWith(".dex")) dex++
                if (lower.endsWith(".so")) {
                    native++
                    if (lower.endsWith("libil2cpp.so")) il2cpp = true
                }
                if (lower.endsWith(".bundle")) bundles++
                if (lower.contains("global-metadata.dat") || lower.contains("metadata/global-metadata")) metadata = true
                if (lower == "androidmanifest.xml") manifestSeen = true
                if (lower.contains("addressables") || lower.contains("catalog") ||
                    lower.contains("config") || lower.contains("metadata") ||
                    lower.contains("manifest") || lower.endsWith(".json") ||
                    lower.endsWith(".xml") || lower.endsWith(".txt") ||
                    lower.endsWith(".properties") || lower.endsWith(".dex")) {
                    if (interesting.size < 120) interesting.add(n)
                }

                // Avoid loading huge Unity bundles/native libraries wholesale.
                if (e.size in 1..(8L * 1024 * 1024) &&
                    (lower.endsWith(".json") || lower.endsWith(".xml") ||
                     lower.endsWith(".txt") || lower.endsWith(".properties") ||
                     lower.endsWith(".dex") || lower.contains("manifest") ||
                     lower.contains("config") || lower.contains("catalog"))) {
                    val bytes = zip.getInputStream(e).use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var read: Int
                        var consumed = 0
                        while (input.read(buf).also { read = it } > 0 && consumed < 8 * 1024 * 1024) {
                            val take = minOf(read, 8 * 1024 * 1024 - consumed)
                            out.write(buf, 0, take)
                            consumed += take
                        }
                        out.toByteArray()
                    }
                    val s = bytes.toString(Charsets.ISO_8859_1)
                    urlRegex.findAll(s).take(80).forEach { endpoints.add(it.value) }
                    permissionRegex.findAll(s).take(100).forEach { permissions.add(it.value) }
                    for (rx in secretRegexes) {
                        rx.findAll(s).take(20).forEach { match ->
                            val raw = match.value.take(100)
                            secretHits.add("$n: ${raw.take(80)}")
                        }
                    }
                    if (Regex("""(?i)usesCleartextTraffic\s*=\s*["']?true""").containsMatchIn(s) ||
                        Regex("""(?i)cleartextTrafficPermitted\s*=\s*["']?true""").containsMatchIn(s)) cleartext = true
                    if (Regex("""(?i)(debuggable\s*=\s*["']?true|developmentBuild|enableDebugLogging)""").containsMatchIn(s)) debugMarkers++
                }
            }
        }

        if (cleartext) findings.add(Finding("HIGH", "Cleartext traffic explicitly enabled",
            "A readable config/manifest-like entry contains a cleartext-traffic enablement marker. Confirm the decoded manifest and network policy."))
        if (secretHits.isNotEmpty()) findings.add(Finding("HIGH", "Possible embedded credential or secret",
            "${secretHits.size} possible match(es). These can be false positives; verify whether values are live credentials and whether they are intended to be public."))
        if (endpoints.isNotEmpty()) findings.add(Finding("MEDIUM", "Unencrypted HTTP endpoints found",
            "${endpoints.size} distinct endpoint string(s) found in scanned text-like entries. HTTP may be intentional for redirects/CDNs, but sensitive traffic should use TLS."))
        if (debugMarkers > 0) findings.add(Finding("MEDIUM", "Debug/development markers found",
            "$debugMarkers config-like file(s) contain debug/development indicators; this does not prove the production app is debuggable."))
        if (il2cpp) findings.add(Finding("INFO", "Unity IL2CPP binary present",
            "libil2cpp.so detected. Managed gameplay code is compiled to native code; this scanner does not decompile or modify it."))
        if (metadata) findings.add(Finding("INFO", "IL2CPP metadata file present",
            "A global-metadata.dat-like file was found; class/method metadata may be extractable with dedicated offline tooling."))
        if (bundles > 0) findings.add(Finding("INFO", "Unity asset bundles found",
            "$bundles bundle(s) detected; catalogs and bundle contents can be inventoried in a later analysis pass."))
        if (permissions.isNotEmpty()) findings.add(Finding("INFO", "Permission strings observed",
            permissions.take(40).joinToString(", ")))
        if (findings.isEmpty()) findings.add(Finding("INFO", "No indicators matched this scan",
            "This is not a clean bill of health. Binary manifests, compiled native code, encrypted content, runtime behavior and server-side controls were not fully analyzed."))

        return buildString {
            appendLine("LUCKY DEFENSE LAB — DEFENSIVE SECURITY SCAN")
            appendLine("File: ${file.name}")
            appendLine("Size: ${file.length()} bytes")
            appendLine("Archive entries: $entries")
            appendLine("Estimated uncompressed bytes: $totalBytes")
            appendLine("DEX: $dex | Native libraries: $native | Unity bundles: $bundles")
            appendLine()
            appendLine("FINDINGS (${findings.size})")
            findings.forEachIndexed { i, f ->
                appendLine("${i + 1}. [${f.severity}] ${f.title}")
                appendLine("   ${f.detail}")
            }
            appendLine()
            appendLine("POSSIBLE HTTP ENDPOINTS (first 40)")
            endpoints.take(40).forEach { appendLine(it) }
            appendLine()
            appendLine("POSSIBLE SECRET MATCHES (redacted to 80 chars)")
            secretHits.take(30).forEach { appendLine(it) }
            appendLine()
            appendLine("INTERESTING FILE PATHS (first 120)")
            interesting.forEach { appendLine(it) }
            appendLine()
            appendLine("LIMITATIONS")
            appendLine("Static offline triage only. Findings are indicators, not confirmed vulnerabilities.")
            appendLine("Binary AndroidManifest.xml decoding, full DEX/IL2CPP decompilation, cryptographic validation, dynamic testing, live memory, private app data, network interception and server-side testing are not performed.")
            appendLine("No exploit payloads, bypasses, or changes to the original app are generated.")
        }
    }
}
