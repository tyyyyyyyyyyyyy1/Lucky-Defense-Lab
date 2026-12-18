package com.luckydefenselab

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.graphics.Typeface
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private val knownPackage = "com.percent.aos.luckydefense"
    private var targetPackage = knownPackage
    private lateinit var report: TextView
    private val apkFiles = mutableListOf<Pair<String, File>>()
    private var pendingExport: File? = null
    private var selectedInspectionFile: File? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(28, 32, 28, 24)
            setBackgroundColor(0xFF101014.toInt())
        }
        val title = TextView(this).apply {
            text = "☠  LUCKY DEFENSE LAB"
            textSize = 23f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(0xFFFF5555.toInt())
        }
        val subtitle = TextView(this).apply {
            text = "On-device APK inspector • No root • No upload"
            textSize = 14f
            setTextColor(0xFFBBBBBB.toInt())
            setPadding(0, 8, 0, 18)
        }
        val select = Button(this).apply {
            text = "SELECT EXPORTED APK TO INSPECT"
            setOnClickListener { selectApkForInspection() }
        }
        val securityScan = Button(this).apply {
            text = "RUN DEFENSIVE SECURITY SCAN"
            setOnClickListener { scanSelectedFile() }
        }
        val copy = Button(this).apply {
            text = "COPY REPORT"
            setOnClickListener { copyReport() }
        }
        val share = Button(this).apply {
            text = "SHARE REPORT"
            setOnClickListener { shareReport() }
        }
        val scan = Button(this).apply {
            text = "SCAN INSTALLED LUCKY DEFENSE"
            setOnClickListener { scanInstalledGame() }
        }
        val export = Button(this).apply {
            text = "EXPORT NEXT INSTALLED APK"
            setOnClickListener { exportNextApk() }
        }
        report = TextView(this).apply {
            text = "Choose SELECT EXPORTED APK TO INSPECT and pick the base.apk you saved with My Files.\n\nThe report is generated locally on this phone."
            textSize = 13f
            setTextColor(0xFFE8E8E8.toInt())
            setPadding(0, 16, 0, 16)
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(select)
        root.addView(securityScan)
        root.addView(copy)
        root.addView(share)
        root.addView(scan)
        root.addView(export)
        root.addView(ScrollView(this).apply { addView(report) },
            LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun selectApkForInspection() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf(
                "application/vnd.android.package-archive",
                "application/zip",
                "application/octet-stream"
            ))
        }
        startActivityForResult(intent, 4201)
    }

    private fun inspectSelectedApk(uri: Uri) {
        report.text = "Reading APK locally…"
        try {
            val temp = File(cacheDir, "selected-inspection.apk")
            contentResolver.openInputStream(uri)?.use { input ->
                temp.outputStream().use { output -> input.copyTo(output) }
            } ?: error("Android could not open the selected file.")
            selectedInspectionFile = temp
            val out = StringBuilder()
            out.appendLine("LUCKY DEFENSE LAB — APK INSPECTION")
            out.appendLine("Generated: ${java.util.Date()}")
            out.appendLine("Selected file size: ${temp.length()} bytes")
            out.appendLine("Selected file SHA-256: ${hashFile(temp)}")
            out.appendLine()

            val flags = if (Build.VERSION.SDK_INT >= 28)
                PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
            @Suppress("DEPRECATION")
            val info = packageManager.getPackageArchiveInfo(temp.absolutePath, flags)
            if (info != null) {
                out.appendLine("PACKAGE METADATA")
                out.appendLine("Package: ${info.packageName}")
                out.appendLine("Version name: ${info.versionName ?: "unknown"}")
                out.appendLine("Version code: ${if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode}")
                val signatures = if (Build.VERSION.SDK_INT >= 28)
                    info.signingInfo?.apkContentsSigners?.map { it.toByteArray() }
                else info.signatures?.map { it.toByteArray() }
                out.appendLine("Signing certificate SHA-256:")
                signatures.orEmpty().forEach { out.appendLine("  ${sha256(it)}") }
            } else {
                out.appendLine("PACKAGE METADATA: Android could not parse this as an installable APK.")
            }
            out.appendLine()
            out.appendLine("ARCHIVE CONTENTS")
            var count = 0
            var totalUncompressed = 0L
            var dexCount = 0
            var nativeCount = 0
            var assetCount = 0
            var resourceCount = 0
            val notable = mutableListOf<String>()
            val dexDetails = mutableListOf<String>()
            val nativeDetails = mutableListOf<String>()
            val assetExamples = mutableListOf<String>()
            ZipFile(temp).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    count++
                    if (!entry.isDirectory) totalUncompressed += entry.size.coerceAtLeast(0)
                    val name = entry.name
                    when {
                        name.matches(Regex("classes(\\d*)\\.dex")) -> {
                            dexCount++
                            dexDetails.add("$name | ${entry.size} bytes | CRC ${entry.crc}")
                        }
                        name.startsWith("lib/") && name.endsWith(".so") -> {
                            nativeCount++
                            if (nativeDetails.size < 100) nativeDetails.add("$name | ${entry.size} bytes")
                        }
                        name.startsWith("assets/") -> {
                            assetCount++
                            if (assetExamples.size < 80) assetExamples.add(name)
                        }
                        name.startsWith("res/") -> resourceCount++
                    }
                    if (name.equals("AndroidManifest.xml", true) ||
                        name.equals("resources.arsc", true) ||
                        name.startsWith("META-INF/")) notable.add(name)
                }
            }
            out.appendLine("Archive entries: $count")
            out.appendLine("Estimated uncompressed total: $totalUncompressed bytes")
            out.appendLine("DEX files: $dexCount")
            out.appendLine("Native libraries (.so): $nativeCount")
            out.appendLine("Asset files: $assetCount")
            out.appendLine("Resource files: $resourceCount")
            out.appendLine()
            out.appendLine("DEX FILES")
            if (dexDetails.isEmpty()) out.appendLine("None found")
            dexDetails.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("NATIVE LIBRARIES (first 100)")
            nativeDetails.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("ASSET PATHS (first 80)")
            assetExamples.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("KEY ARCHIVE FILES")
            notable.distinct().forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("INSPECTION NOTES")
            out.appendLine("• This is a static inspection of the selected APK archive.")
            out.appendLine("• Android's package parser may expose package/version/signing details; binary manifest internals are not decoded by this basic report.")
            out.appendLine("• This report does not inspect live game memory, private app data, network traffic, or server-side state.")
            out.appendLine("• No files in the installed game or selected original APK were modified.")
            report.text = out.toString()
            Toast.makeText(this, "APK inspection complete", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            report.text = "APK INSPECTION FAILED\n${e.javaClass.simpleName}: ${e.message}\n\nTry selecting the original .apk file again."
        }
    }

    private fun scanSelectedFile() {
        val file = selectedInspectionFile
        if (file == null || !file.isFile) {
            Toast.makeText(this, "Select an APK or split file first", Toast.LENGTH_SHORT).show()
            return
        }
        report.text = "Running offline defensive scan… Large Unity files may take a few minutes."
        Thread {
            val result = try {
                SecurityScanner.scan(file)
            } catch (e: Exception) {
                "SECURITY SCAN FAILED\\n" + e.javaClass.simpleName + ": " + e.message
            }
            runOnUiThread {
                report.text = result
                Toast.makeText(this, "Security scan complete", Toast.LENGTH_SHORT).show()
            }
        }.start()
    }

    private fun copyReport() {
        val text = report.text.toString()
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Lucky Defense APK report", text))
        Toast.makeText(this, "Report copied to clipboard", Toast.LENGTH_SHORT).show()
    }

    private fun shareReport() {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Lucky Defense APK inspection report")
            putExtra(Intent.EXTRA_TEXT, report.text.toString())
        }
        startActivity(Intent.createChooser(send, "Share inspection report"))
    }

    @Suppress("DEPRECATION")
    private fun discoverGamePackage(): String? {
        val apps = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        } else packageManager.getInstalledApplications(0)
        val matches = apps.mapNotNull { app ->
            val label = packageManager.getApplicationLabel(app).toString()
            if (label.contains("lucky", true) && label.contains("defense", true)) app.packageName else null
        }
        return when {
            knownPackage in matches -> knownPackage
            matches.isNotEmpty() -> matches.first()
            else -> null
        }
    }

    @Suppress("DEPRECATION")
    private fun getTargetInfo(): PackageInfo =
        if (Build.VERSION.SDK_INT >= 33) packageManager.getPackageInfo(
            targetPackage, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        else packageManager.getPackageInfo(targetPackage, PackageManager.GET_SIGNING_CERTIFICATES)

    private fun scanInstalledGame() {
        apkFiles.clear()
        try {
            val discovered = discoverGamePackage()
            if (discovered == null) {
                report.text = "Could not find an installed launcher app named Lucky Defense."
                return
            }
            targetPackage = discovered
            val info = getTargetInfo()
            val app = info.applicationInfo ?: error("Package has no application information")
            val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode.toString() else info.versionCode.toString()
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) packageManager.getInstallSourceInfo(targetPackage).installingPackageName ?: "Not reported"
                else packageManager.getInstallerPackageName(targetPackage) ?: "Not reported"
            } catch (_: Exception) { "Not available" }
            val base = File(app.sourceDir)
            if (base.isFile && base.canRead()) apkFiles.add("base.apk" to base)
            app.splitSourceDirs?.forEachIndexed { index, path ->
                val split = File(path)
                if (split.isFile && split.canRead()) apkFiles.add("split-$index.apk" to split)
            }
            val certs = try {
                val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners?.map { it.toByteArray() }
                    else info.signatures?.map { it.toByteArray() }
                signatures.orEmpty().map { sha256(it) }.distinct()
            } catch (_: Exception) { emptyList() }
            val out = StringBuilder()
            out.appendLine("APP: ${packageManager.getApplicationLabel(app)}")
            out.appendLine("PACKAGE: $targetPackage")
            out.appendLine("VERSION CODE: $version")
            out.appendLine("VERSION NAME: ${info.versionName ?: "unknown"}")
            out.appendLine("INSTALLER: $installer")
            out.appendLine("ANDROID: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            out.appendLine("SIGNING CERTIFICATE SHA-256:")
            certs.forEach { out.appendLine(it) }
            out.appendLine()
            apkFiles.forEach { (name, file) ->
                out.appendLine("$name | ${file.length()} bytes | SHA-256: ${hashFile(file)}")
            }
            out.appendLine("\nFound ${apkFiles.size} APK file(s).")
            report.text = out.toString()
        } catch (e: Exception) {
            report.text = "Installed-app scan failed: ${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun exportNextApk() {
        if (apkFiles.isEmpty()) {
            report.text = report.text.toString() + "\n\nScan first; no APK files are queued."
            return
        }
        val (name, source) = apkFiles.removeAt(0)
        pendingExport = source
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_TITLE, "LuckyDefense-$name")
        }
        startActivityForResult(intent, 4102)
    }

    @Deprecated("Uses activity result for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != Activity.RESULT_OK || data?.data == null) return
        when (requestCode) {
            4201 -> inspectSelectedApk(data.data!!)
            4102 -> {
                val source = pendingExport ?: return
                try {
                    contentResolver.openOutputStream(data.data!!)?.use { output ->
                        FileInputStream(source).use { input -> input.copyTo(output) }
                    } ?: error("Could not open destination")
                    report.text = report.text.toString() + "\n\nExported: ${source.name}"
                } catch (e: Exception) {
                    report.text = report.text.toString() + "\n\nExport failed: ${e.message}"
                } finally { pendingExport = null }
            }
        }
    }

    private fun hashFile(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count <= 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
