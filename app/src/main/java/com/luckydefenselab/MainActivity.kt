package com.luckydefenselab

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.graphics.Typeface
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

class MainActivity : Activity() {
    private val knownPackage = "com.percent.aos.luckydefense"
    private var targetPackage = knownPackage
    private lateinit var report: TextView
    private val apkFiles = mutableListOf<Pair<String, File>>()
    private var pendingExport: File? = null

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
            text = "Installed APK inspector • No root"
            textSize = 14f
            setTextColor(0xFFBBBBBB.toInt())
            setPadding(0, 8, 0, 18)
        }
        val scan = Button(this).apply {
            text = "SCAN INSTALLED LUCKY DEFENSE"
            setOnClickListener { scanInstalledGame() }
        }
        val export = Button(this).apply {
            text = "EXPORT NEXT APK FILE"
            setOnClickListener { exportNextApk() }
        }
        report = TextView(this).apply {
            text = "Tap SCAN to inspect the installed app.\n\nThis reads APK installation files only; it cannot access the game's private data."
            textSize = 13f
            setTextColor(0xFFE8E8E8.toInt())
            setPadding(0, 16, 0, 16)
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(scan)
        root.addView(export)
        root.addView(ScrollView(this).apply { addView(report) },
            LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    @Suppress("DEPRECATION")
    private fun discoverGamePackage(): String? {
        val apps = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(
                PackageManager.ApplicationInfoFlags.of(0)
            )
        } else {
            packageManager.getInstalledApplications(0)
        }
        val matches = apps.mapNotNull { app ->
            val label = packageManager.getApplicationLabel(app).toString()
            if (label.contains("lucky", ignoreCase = true) &&
                label.contains("defense", ignoreCase = true)) app.packageName else null
        }
        return when {
            knownPackage in matches -> knownPackage
            matches.isNotEmpty() -> matches.first()
            else -> null
        }
    }

    @Suppress("DEPRECATION")
    private fun getTargetInfo(): PackageInfo {
        return if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageInfo(targetPackage,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            packageManager.getPackageInfo(targetPackage, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    }

    private fun scanInstalledGame() {
        apkFiles.clear()
        try {
            val discovered = discoverGamePackage()
            if (discovered == null) {
                report.text = "Could not find an installed launcher app named Lucky Defense. If your build uses a different display name, tell me the app name and package ID shown in Android App Info."
                return
            }
            targetPackage = discovered
            val info = getTargetInfo()
            val app = info.applicationInfo ?: error("Package has no application information")
            val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode.toString()
                          else info.versionCode.toString()
            val label = packageManager.getApplicationLabel(app).toString()
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30)
                    packageManager.getInstallSourceInfo(targetPackage).installingPackageName ?: "Not reported"
                else packageManager.getInstallerPackageName(targetPackage) ?: "Not reported"
            } catch (_: Exception) { "Not available" }

            val base = File(app.sourceDir)
            if (base.isFile && base.canRead()) apkFiles.add("base.apk" to base)
            app.splitSourceDirs?.forEachIndexed { index, path ->
                val split = File(path)
                if (split.isFile && split.canRead()) apkFiles.add("split-$index.apk" to split)
            }

            val certs = try {
                val signatures = if (Build.VERSION.SDK_INT >= 28) {
                    info.signingInfo?.apkContentsSigners?.map { it.toByteArray() }
                } else {
                    info.signatures?.map { it.toByteArray() }
                }
                signatures.orEmpty().map { sha256(it) }.distinct()
            } catch (_: Exception) { emptyList() }

            val out = StringBuilder()
            out.appendLine("APP: $label")
            out.appendLine("PACKAGE: $targetPackage")
            out.appendLine("VERSION CODE: $version")
            out.appendLine("VERSION NAME: ${info.versionName ?: "unknown"}")
            out.appendLine("INSTALLER: $installer")
            out.appendLine("ANDROID: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            out.appendLine()
            out.appendLine("SIGNING CERTIFICATE SHA-256:")
            if (certs.isEmpty()) out.appendLine("Not available")
            certs.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("READABLE APK FILES:")
            if (apkFiles.isEmpty()) out.appendLine("No readable APK paths were exposed.")
            apkFiles.forEach { (name, file) ->
                out.appendLine()
                out.appendLine(name)
                out.appendLine("Path: ${file.absolutePath}")
                out.appendLine("Size: ${file.length()} bytes")
                out.appendLine("SHA-256: ${hashFile(file)}")
            }
            out.appendLine()
            out.appendLine("Found ${apkFiles.size} APK file(s). Tap EXPORT NEXT APK FILE to save them one by one.")
            out.appendLine()
            out.appendLine("LIMIT: This cannot read the game's private app data, runtime memory, or server-side data.")
            report.text = out.toString()
        } catch (e: PackageManager.NameNotFoundException) {
            report.text = "Lucky Defense was not found under package $targetPackage.\n\nThe installed build may use a different package ID. This version targets the known package ID.\n\nDetails: ${e.message}"
        } catch (e: Exception) {
            report.text = "Scan failed: ${e.javaClass.simpleName}: ${e.message}\n\nAndroid may restrict access to this installation's APK path."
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
        if (requestCode != 4102 || resultCode != Activity.RESULT_OK) return
        val source = pendingExport ?: return
        val uri = data?.data ?: return
        try {
            contentResolver.openOutputStream(uri)?.use { output ->
                FileInputStream(source).use { input -> input.copyTo(output) }
            } ?: error("Could not open destination")
            report.text = report.text.toString() + "\n\nExported: ${source.name}"
        } catch (e: Exception) {
            report.text = report.text.toString() + "\n\nExport failed: ${e.message}"
        } finally {
            pendingExport = null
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
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
}
