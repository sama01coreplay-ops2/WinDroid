package run.w10m.app

import android.content.Context
import android.util.Log
import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.StringReader
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Universal Windows 10 Mobile app package inspector, pre-processor, and sideload dispatcher.
 *
 * Supports:
 * - `.appx` / `.appxbundle` (signed, debug-signed, test-signed, or unsigned)
 * - `.msix` / `.msixbundle` (unpacked and registered in Developer Mode with MinVersion clamping)
 * - `.xap` (Windows Phone 8.x Silverlight/WinRT via PackageManager + AppInstallCSP fallback)
 * - `.cer` / `.crt` (DER or PEM imported into LocalMachine\Root & TrustedPeople)
 * - `.zip` (GitHub / Visual Studio release archives with auto-discovered main app, dependencies, and sidecar `.cer`)
 */
object AppInstaller {
    private const val TAG = "W10M.Install"
    private const val OS_VERSION = "10.0.15254.0"

    enum class Format(val label: String) {
        APPX("APPX"),
        APPXBUNDLE("APPXBUNDLE"),
        MSIX("MSIX"),
        MSIXBUNDLE("MSIXBUNDLE"),
        XAP("XAP"),
        CERT("CER"),
        ZIP("ZIP"),
        UNKNOWN("FILE"),
    }

    enum class Mode(val jobValue: String) {
        AUTO("auto"),
        LOOSE_DEV("loose"),
        SIGNED_ONLY("package"),
    }

    data class PackageInfo(
        val sourceFile: File,
        val format: Format,
        val displayName: String,
        val packageName: String,
        val publisher: String,
        val version: String,
        val architecture: String,
        val minVersion: String,
        val isSigned: Boolean,
        val productId: String,
        val dependencies: List<String>,
        val bundledDepsCount: Int,
        val sidecarCertName: String?,
        val warnings: List<String>,
    )

    data class JobStatus(
        val jobId: String,
        val state: String,   // queued, running, done, error
        val step: String,
        val hr: String,
        val method: String,
        val message: String,
    ) {
        val isTerminal: Boolean get() = state == "done" || state == "error"
        val isSuccess: Boolean get() = state == "done"
    }

    private fun sideloadRoot(context: Context): File {
        val drive = Windows(context).drive
        val data = WindowsFiles.ensureChildIgnoreCase(drive, "Data")
        val programs = WindowsFiles.ensureChildIgnoreCase(data, "Programs")
        return WindowsFiles.ensureChildIgnoreCase(programs, "W10MSideload")
    }

    fun queueDir(context: Context): File = File(sideloadRoot(context), "Queue").apply { mkdirs() }
    fun statusDir(context: Context): File = File(sideloadRoot(context), "Status").apply { mkdirs() }
    fun stageDir(context: Context): File = File(sideloadRoot(context), "Stage").apply { mkdirs() }
    fun appsDir(context: Context): File = File(sideloadRoot(context), "Apps").apply { mkdirs() }

    fun hasPendingJobs(context: Context): Boolean {
        val dir = File(sideloadRoot(context), "Queue")
        return dir.isDirectory && dir.listFiles()?.any { it.isFile && it.name.endsWith(".job") } == true
    }

    fun detectFormat(file: File): Format {
        val ext = file.name.substringAfterLast('.', "").lowercase(Locale.US)
        return when (ext) {
            "appx" -> Format.APPX
            "appxbundle" -> Format.APPXBUNDLE
            "msix" -> Format.MSIX
            "msixbundle" -> Format.MSIXBUNDLE
            "xap" -> Format.XAP
            "cer", "crt" -> Format.CERT
            "zip" -> Format.ZIP
            else -> Format.UNKNOWN
        }
    }

    /** Inspects a local package file and extracts metadata + compatibility hints without modifying Windows. */
    fun inspect(file: File): PackageInfo {
        val format = detectFormat(file)
        return when (format) {
            Format.APPX, Format.MSIX -> inspectAppx(file, format)
            Format.APPXBUNDLE, Format.MSIXBUNDLE -> inspectBundle(file, format)
            Format.XAP -> inspectXap(file)
            Format.CERT -> PackageInfo(
                sourceFile = file,
                format = Format.CERT,
                displayName = file.name,
                packageName = file.nameWithoutExtension,
                publisher = "LocalMachine\\Root & TrustedPeople",
                version = "",
                architecture = "all",
                minVersion = "",
                isSigned = true,
                productId = "",
                dependencies = emptyList(),
                bundledDepsCount = 0,
                sidecarCertName = file.name,
                warnings = emptyList(),
            )
            Format.ZIP -> inspectZipArchive(file)
            Format.UNKNOWN -> PackageInfo(
                sourceFile = file,
                format = Format.UNKNOWN,
                displayName = file.name,
                packageName = file.nameWithoutExtension,
                publisher = "",
                version = "",
                architecture = "",
                minVersion = "",
                isSigned = false,
                productId = "",
                dependencies = emptyList(),
                bundledDepsCount = 0,
                sidecarCertName = null,
                warnings = listOf("Unrecognized file extension"),
            )
        }
    }

    private fun inspectAppx(file: File, format: Format): PackageInfo {
        val warnings = mutableListOf<String>()
        var displayName = file.nameWithoutExtension
        var pkgName = ""
        var publisher = ""
        var version = ""
        var arch = ""
        var minVer = ""
        var isSigned = false
        val deps = mutableListOf<String>()

        runCatching {
            ZipFile(file).use { zf ->
                isSigned = zf.getEntry("AppxSignature.p7x") != null
                val entry = zf.entries().asSequence().firstOrNull { it.name.equals("AppxManifest.xml", ignoreCase = true) }
                if (entry != null) {
                    val xml = zf.getInputStream(entry).bufferedReader().use { it.readText() }
                    val parsed = parseAppxManifest(xml)
                    if (parsed.displayName.isNotBlank() && !parsed.displayName.startsWith("ms-resource:")) {
                        displayName = parsed.displayName
                    } else if (parsed.name.isNotBlank()) {
                        displayName = parsed.name
                    }
                    pkgName = parsed.name
                    publisher = parsed.publisher
                    version = parsed.version
                    arch = parsed.arch
                    minVer = parsed.minVersion
                    deps += parsed.dependencies
                } else {
                    warnings += "AppxManifest.xml not found inside archive"
                }
            }
        }.onFailure {
            warnings += "Could not read archive: ${it.message}"
        }

        if (!isSigned) warnings += "Unsigned package — will install via Developer Mode"
        if (format == Format.MSIX) warnings += "MSIX package — will unpack & register in Developer Mode"
        if (arch.equals("x86", true) || arch.equals("x64", true)) {
            warnings += "Architecture is $arch (Windows 10 Mobile ARM64 supports arm64 / arm / neutral)"
        }
        if (minVer.isNotBlank() && compareVersions(minVer, OS_VERSION) > 0) {
            warnings += "MinVersion $minVer > $OS_VERSION — will automatically clamp to $OS_VERSION"
        }

        return PackageInfo(
            sourceFile = file,
            format = format,
            displayName = displayName,
            packageName = pkgName,
            publisher = publisher,
            version = version,
            architecture = arch.ifBlank { "neutral" },
            minVersion = minVer,
            isSigned = isSigned,
            productId = "",
            dependencies = deps,
            bundledDepsCount = 0,
            sidecarCertName = null,
            warnings = warnings,
        )
    }

    private data class BundleMember(
        val fileName: String,
        val type: String, // Application or Resource
        val arch: String,
        val version: String,
    )

    private fun inspectBundle(file: File, format: Format): PackageInfo {
        val warnings = mutableListOf<String>()
        var displayName = file.nameWithoutExtension
        var pkgName = ""
        var publisher = ""
        var version = ""
        var chosenArch = ""
        var isSigned = false
        val members = mutableListOf<BundleMember>()

        runCatching {
            ZipFile(file).use { zf ->
                isSigned = zf.getEntry("AppxSignature.p7x") != null
                val entry = zf.entries().asSequence().firstOrNull {
                    it.name.replace('\\', '/').equals("AppxMetadata/AppxBundleManifest.xml", ignoreCase = true)
                }
                if (entry != null) {
                    val xml = zf.getInputStream(entry).bufferedReader().use { it.readText() }
                    val p = Xml.newPullParser()
                    p.setInput(StringReader(xml))
                    while (p.eventType != XmlPullParser.END_DOCUMENT) {
                        if (p.eventType == XmlPullParser.START_TAG) {
                            when (p.name) {
                                "Identity" -> {
                                    pkgName = p.getAttributeValue(null, "Name") ?: pkgName
                                    publisher = p.getAttributeValue(null, "Publisher") ?: publisher
                                    version = p.getAttributeValue(null, "Version") ?: version
                                }
                                "Package" -> {
                                    val fn = p.getAttributeValue(null, "FileName")
                                    if (!fn.isNullOrBlank()) {
                                        members += BundleMember(
                                            fileName = fn,
                                            type = p.getAttributeValue(null, "Type") ?: "",
                                            arch = p.getAttributeValue(null, "Architecture") ?: "neutral",
                                            version = p.getAttributeValue(null, "Version") ?: "",
                                        )
                                    }
                                }
                            }
                        }
                        p.next()
                    }
                }
            }
        }.onFailure {
            warnings += "Could not read bundle: ${it.message}"
        }

        if (pkgName.isNotBlank()) displayName = pkgName
        val appMembers = members.filter { it.type.equals("Application", ignoreCase = true) }
        val best = pickBestBundleApp(appMembers)
        chosenArch = best?.arch ?: appMembers.joinToString("/") { it.arch }.ifBlank { "unknown" }

        if (!isSigned) warnings += "Unsigned bundle — will unpack best ARM package & install via Developer Mode"
        if (format == Format.MSIXBUNDLE) warnings += "MSIXBundle — will unpack best ARM package & install via Developer Mode"
        if (appMembers.isNotEmpty() && best == null) {
            warnings += "No ARM64/ARM/neutral package found in bundle (contains: ${appMembers.joinToString { it.arch }})"
        }

        return PackageInfo(
            sourceFile = file,
            format = format,
            displayName = displayName,
            packageName = pkgName,
            publisher = publisher,
            version = version,
            architecture = chosenArch,
            minVersion = "",
            isSigned = isSigned,
            productId = "",
            dependencies = emptyList(),
            bundledDepsCount = 0,
            sidecarCertName = null,
            warnings = warnings,
        )
    }

    private fun inspectXap(file: File): PackageInfo {
        val warnings = mutableListOf<String>()
        var title = file.nameWithoutExtension
        var version = ""
        var publisher = ""
        var productId = ""

        runCatching {
            ZipFile(file).use { zf ->
                val wm = zf.entries().asSequence().firstOrNull {
                    it.name.equals("WMAppManifest.xml", ignoreCase = true)
                }
                if (wm != null) {
                    val xml = zf.getInputStream(wm).bufferedReader().use { it.readText() }
                    val p = Xml.newPullParser()
                    p.setInput(StringReader(xml))
                    while (p.eventType != XmlPullParser.END_DOCUMENT) {
                        if (p.eventType == XmlPullParser.START_TAG && p.name == "App") {
                            val t = p.getAttributeValue(null, "Title")
                            if (!t.isNullOrBlank() && !t.startsWith("@")) title = t
                            version = p.getAttributeValue(null, "Version") ?: version
                            publisher = p.getAttributeValue(null, "Publisher") ?: publisher
                            productId = p.getAttributeValue(null, "ProductID") ?: productId
                        }
                        p.next()
                    }
                } else {
                    warnings += "WMAppManifest.xml not found inside XAP"
                }
            }
        }.onFailure {
            warnings += "Could not inspect XAP: ${it.message}"
        }

        return PackageInfo(
            sourceFile = file,
            format = Format.XAP,
            displayName = title,
            packageName = title,
            publisher = publisher,
            version = version,
            architecture = "arm",
            minVersion = "",
            isSigned = false,
            productId = productId,
            dependencies = emptyList(),
            bundledDepsCount = 0,
            sidecarCertName = null,
            warnings = warnings,
        )
    }

    private fun inspectZipArchive(file: File): PackageInfo {
        val warnings = mutableListOf<String>()
        var mainEntry: String? = null
        var depCount = 0
        var certName: String? = null

        runCatching {
            ZipFile(file).use { zf ->
                val names = zf.entries().asSequence().filter { !it.isDirectory }.map { it.name.replace('\\', '/') }.toList()
                val pkgs = names.filter {
                    val ext = it.substringAfterLast('.', "").lowercase(Locale.US)
                    ext in setOf("appx", "appxbundle", "msix", "msixbundle", "xap")
                }
                val deps = pkgs.filter { it.contains("dependenc", ignoreCase = true) }
                val mains = pkgs.filterNot { it.contains("dependenc", ignoreCase = true) }
                mainEntry = pickBestPackagePath(mains) ?: pickBestPackagePath(pkgs)
                depCount = deps.size
                certName = names.firstOrNull { it.endsWith(".cer", ignoreCase = true) || it.endsWith(".crt", ignoreCase = true) }
                    ?.substringAfterLast('/')
            }
        }.onFailure {
            warnings += "Could not inspect ZIP: ${it.message}"
        }

        if (mainEntry == null) {
            warnings += "No .appx / .appxbundle / .msix / .xap found inside ZIP"
        }
        return PackageInfo(
            sourceFile = file,
            format = Format.ZIP,
            displayName = mainEntry?.substringAfterLast('/') ?: file.name,
            packageName = mainEntry?.substringAfterLast('/')?.substringBeforeLast('.') ?: file.nameWithoutExtension,
            publisher = "",
            version = "",
            architecture = guessArchFromPath(mainEntry ?: "") ?: "auto",
            minVersion = "",
            isSigned = certName != null,
            productId = "",
            dependencies = emptyList(),
            bundledDepsCount = depCount,
            sidecarCertName = certName,
            warnings = warnings,
        )
    }

    /**
     * Stages, pre-processes (unpacks / clamps MinVersion / resolves dependencies / extracts ZIP or bundle),
     * writes the `.job` file into `C:\Data\Programs\W10MSideload\Queue\`, and triggers Windows `setup.exe`
     * if Windows is currently running.
     */
    fun prepareAndQueue(
        context: Context,
        sourceFile: File,
        mode: Mode = Mode.AUTO,
        extraDeps: List<File> = emptyList(),
        extraCert: File? = null,
    ): String {
        val drive = Windows(context).drive
        if (!drive.isDirectory) throw IOException("Windows drive is not unpacked yet")

        val jobId = "${System.currentTimeMillis()}_${(1000..9999).random()}"
        val stage = File(stageDir(context), jobId).apply { mkdirs() }
        writeInitialStatus(context, jobId, "Preparing package...")

        val collectedDeps = mutableListOf<File>()
        val collectedLooseDeps = mutableListOf<File>()
        var certFile: File? = extraCert?.takeIf { it.isFile }?.let { copyInto(it, stage) }
        var mainFile: File = sourceFile

        // Copy user-supplied extra dependencies into stage.
        for (d in extraDeps) {
            if (d.isFile) collectedDeps += copyInto(d, stage)
        }

        // If ZIP release archive, extract main package, matching ARM/ARM64 dependencies, and sidecar cert.
        if (detectFormat(mainFile) == Format.ZIP) {
            val extracted = extractZipRelease(mainFile, stage)
            mainFile = extracted.mainPackage
                ?: throw IOException("No Windows app package (.appx / .msix / .xap) found inside ${sourceFile.name}")
            collectedDeps += extracted.dependencies
            if (certFile == null) certFile = extracted.cert
        } else {
            mainFile = copyInto(mainFile, stage)
        }

        val format = detectFormat(mainFile)
        if (format == Format.CERT) {
            writeJob(
                context = context,
                jobId = jobId,
                fields = linkedMapOf(
                    "id" to jobId,
                    "mode" to "cert",
                    "cert" to WindowsFiles.toWindowsPath(drive, mainFile),
                ),
            )
            triggerIfRunning(context)
            return jobId
        }

        val info = inspect(mainFile)
        var looseDir: File? = null
        var jobMode = mode.jobValue
        var pkgName = info.packageName
        var pkgPublisher = info.publisher
        var productId = info.productId

        // Auto-add matching preinstalled framework packages from C:\Programs\CommonFiles\Xaps\ when declared as dependencies.
        val systemDepPaths = resolveSystemFrameworkDeps(drive, info.dependencies)

        when (format) {
            Format.XAP -> {
                jobMode = "xap"
            }
            Format.APPX, Format.MSIX -> {
                val mustUseLoose = mode == Mode.LOOSE_DEV ||
                    format == Format.MSIX ||
                    !info.isSigned ||
                    (info.minVersion.isNotBlank() && compareVersions(info.minVersion, OS_VERSION) > 0)
                if (mode != Mode.SIGNED_ONLY) {
                    val prepared = unpackAppxToLoose(context, mainFile, info.packageName.ifBlank { mainFile.nameWithoutExtension })
                    looseDir = prepared.dir
                    if (prepared.pkgName.isNotBlank()) pkgName = prepared.pkgName
                    if (prepared.publisher.isNotBlank()) pkgPublisher = prepared.publisher
                    if (mustUseLoose) jobMode = "loose"
                }
            }
            Format.APPXBUNDLE, Format.MSIXBUNDLE -> {
                val mustUseLoose = mode == Mode.LOOSE_DEV || format == Format.MSIXBUNDLE || !info.isSigned
                if (mode != Mode.SIGNED_ONLY) {
                    val prepared = runCatching { unpackBundleToLoose(context, mainFile, stage) }.getOrNull()
                    if (prepared != null) {
                        looseDir = prepared.dir
                        if (prepared.pkgName.isNotBlank()) pkgName = prepared.pkgName
                        if (prepared.publisher.isNotBlank()) pkgPublisher = prepared.publisher
                        // Also resolve framework dependencies discovered inside the bundle's inner AppxManifest.xml!
                        systemDepPaths += resolveSystemFrameworkDeps(drive, prepared.dependencies)
                        if (mustUseLoose) jobMode = "loose"
                    } else if (mustUseLoose) {
                        throw IOException("Bundle contains no compatible ARM64 / ARM / neutral package")
                    }
                }
            }
            else -> throw IOException("Unsupported package format: ${mainFile.name}")
        }

        // For any unsigned/MSIX dependency files, prepare loose fallback dirs too.
        for (dep in collectedDeps.toList()) {
            val df = detectFormat(dep)
            if (df == Format.APPX || df == Format.MSIX) {
                val dInfo = inspect(dep)
                if (!dInfo.isSigned || df == Format.MSIX) {
                    runCatching {
                        val lp = unpackAppxToLoose(context, dep, "Dep_${dInfo.packageName.ifBlank { dep.nameWithoutExtension }}")
                        collectedLooseDeps += lp.dir
                    }
                }
            }
        }

        val allDepWinPaths = (collectedDeps.map { WindowsFiles.toWindowsPath(drive, it) } + systemDepPaths).distinct()
        val allLooseDepWinPaths = collectedLooseDeps.map { WindowsFiles.toWindowsPath(drive, it) }.distinct()

        val fields = linkedMapOf(
            "id" to jobId,
            "mode" to jobMode,
            "file" to WindowsFiles.toWindowsPath(drive, mainFile),
        )
        if (looseDir != null) fields["loose"] = WindowsFiles.toWindowsPath(drive, looseDir)
        if (allDepWinPaths.isNotEmpty()) fields["deps"] = allDepWinPaths.joinToString("|")
        if (allLooseDepWinPaths.isNotEmpty()) fields["loose_deps"] = allLooseDepWinPaths.joinToString("|")
        if (certFile != null) fields["cert"] = WindowsFiles.toWindowsPath(drive, certFile)
        if (pkgName.isNotBlank()) fields["pkg_name"] = pkgName
        if (pkgPublisher.isNotBlank()) fields["pkg_publisher"] = pkgPublisher
        if (productId.isNotBlank()) fields["product_id"] = productId

        writeJob(context, jobId, fields)
        triggerIfRunning(context)
        return jobId
    }

    fun triggerIfRunning(context: Context): Boolean {
        val session = Session.get(context)
        return session.triggerInstallQueue()
    }

    fun readStatus(context: Context, jobId: String): JobStatus? {
        val f = File(statusDir(context), "$jobId.txt")
        if (!f.isFile) return null
        val map = mutableMapOf<String, String>()
        runCatching {
            f.readLines(Charsets.UTF_8).forEach { line ->
                val eq = line.indexOf('=')
                if (eq > 0) map[line.substring(0, eq)] = line.substring(eq + 1)
            }
        }
        return JobStatus(
            jobId = jobId,
            state = map["state"] ?: "queued",
            step = map["step"] ?: "queued",
            hr = map["hr"] ?: "0x00000000",
            method = map["method"] ?: "",
            message = map["message"] ?: "",
        )
    }

    /** Human-friendly hint for common Windows AppX / XAP deployment HRESULT codes. */
    fun explainError(context: Context, status: JobStatus): String {
        val code = status.hr.lowercase(Locale.US)
        val hint = when (code) {
            "0x80073cf3" -> context.getString(R.string.install_hint_dependency)
            "0x800b0109", "0x800b010a", "0x800b0100" -> context.getString(R.string.install_hint_cert)
            "0x80073cff" -> context.getString(R.string.install_hint_sideload)
            "0x80073cfd" -> context.getString(R.string.install_hint_compat)
            "0x80073cf0" -> context.getString(R.string.install_hint_open)
            "0x80073d06" -> context.getString(R.string.install_hint_version)
            else -> null
        }
        return buildString {
            if (status.message.isNotBlank()) append(status.message)
            if (status.hr.isNotBlank() && status.hr != "0x00000000" && !status.message.contains(status.hr, ignoreCase = true)) {
                if (isNotEmpty()) append("\n")
                append("HRESULT: ${status.hr}")
            }
            if (hint != null) {
                if (isNotEmpty()) append("\n\n")
                append(hint)
            }
        }
    }

    // ── Internal helpers ────────────────────────────────────────────────────

    private data class ParsedManifest(
        val name: String,
        val publisher: String,
        val version: String,
        val arch: String,
        val displayName: String,
        val minVersion: String,
        val dependencies: List<String>,
    )

    private fun parseAppxManifest(xml: String): ParsedManifest {
        var name = ""
        var publisher = ""
        var version = ""
        var arch = ""
        var displayName = ""
        var minVersion = ""
        val deps = mutableListOf<String>()

        val p = Xml.newPullParser()
        p.setInput(StringReader(xml))
        var inDisplayName = false
        while (p.eventType != XmlPullParser.END_DOCUMENT) {
            when (p.eventType) {
                XmlPullParser.START_TAG -> {
                    when (p.name) {
                        "Identity" -> {
                            name = p.getAttributeValue(null, "Name") ?: name
                            publisher = p.getAttributeValue(null, "Publisher") ?: publisher
                            version = p.getAttributeValue(null, "Version") ?: version
                            arch = p.getAttributeValue(null, "ProcessorArchitecture") ?: arch
                        }
                        "DisplayName" -> inDisplayName = true
                        "TargetDeviceFamily" -> {
                            val mv = p.getAttributeValue(null, "MinVersion")
                            if (!mv.isNullOrBlank()) minVersion = mv
                        }
                        "PackageDependency" -> {
                            val dn = p.getAttributeValue(null, "Name")
                            if (!dn.isNullOrBlank()) deps += dn
                        }
                    }
                }
                XmlPullParser.TEXT -> {
                    if (inDisplayName && displayName.isBlank()) displayName = p.text?.trim().orEmpty()
                }
                XmlPullParser.END_TAG -> {
                    if (p.name == "DisplayName") inDisplayName = false
                }
            }
            p.next()
        }
        return ParsedManifest(name, publisher, version, arch, displayName, minVersion, deps)
    }

    private data class LoosePrepared(
        val dir: File,
        val pkgName: String,
        val publisher: String,
        val dependencies: List<String>,
    )

    private val STRIP_ENTRIES = setOf(
        "appxsignature.p7x",
        "appxblockmap.xml",
        "[content_types].xml",
        "appxmetadata/codeintegrity.cat",
    )

    private fun safeFolderName(raw: String): String =
        raw.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifBlank { "App_${System.currentTimeMillis()}" }

    private fun unpackAppxToLoose(context: Context, appx: File, folderKey: String): LoosePrepared {
        val target = File(appsDir(context), safeFolderName(folderKey))
        val tmp = File(appsDir(context), ".${target.name}.${System.currentTimeMillis()}.tmp")
        tmp.mkdirs()
        try {
            extractZipStrippingSignatures(appx, tmp)
            val manifestFile = File(tmp, "AppxManifest.xml").takeIf { it.isFile }
                ?: tmp.listFiles()?.firstOrNull { it.name.equals("AppxManifest.xml", ignoreCase = true) }
                ?: throw IOException("AppxManifest.xml missing in ${appx.name}")
            val originalXml = manifestFile.readText(Charsets.UTF_8).removePrefix("\uFEFF")
            val patchedXml = patchManifestForW10M(originalXml)
            if (patchedXml != originalXml) {
                manifestFile.writeText(patchedXml.replace("\uFEFF", ""), Charsets.UTF_8)
            }
            val parsed = parseAppxManifest(patchedXml)
            val finalDir = File(appsDir(context), safeFolderName(parsed.name.ifBlank { folderKey }))
            WindowsFiles.deleteRecursivelySafe(finalDir)
            if (!tmp.renameTo(finalDir)) {
                throw IOException("Could not move unpacked package into ${finalDir.name}")
            }
            return LoosePrepared(finalDir, parsed.name, parsed.publisher, parsed.dependencies)
        } catch (e: Exception) {
            WindowsFiles.deleteRecursivelySafe(tmp)
            throw e
        }
    }

    private fun unpackBundleToLoose(context: Context, bundle: File, stage: File): LoosePrepared {
        val members = mutableListOf<BundleMember>()
        ZipFile(bundle).use { zf ->
            val manifestEntry = zf.entries().asSequence().firstOrNull {
                it.name.replace('\\', '/').equals("AppxMetadata/AppxBundleManifest.xml", ignoreCase = true)
            } ?: throw IOException("AppxBundleManifest.xml missing")
            val xml = zf.getInputStream(manifestEntry).bufferedReader().use { it.readText() }
            val p = Xml.newPullParser()
            p.setInput(StringReader(xml))
            while (p.eventType != XmlPullParser.END_DOCUMENT) {
                if (p.eventType == XmlPullParser.START_TAG && p.name == "Package") {
                    val fn = p.getAttributeValue(null, "FileName")
                    if (!fn.isNullOrBlank()) {
                        members += BundleMember(
                            fileName = fn,
                            type = p.getAttributeValue(null, "Type") ?: "",
                            arch = p.getAttributeValue(null, "Architecture") ?: "neutral",
                            version = p.getAttributeValue(null, "Version") ?: "",
                        )
                    }
                }
                p.next()
            }
            val appMember = pickBestBundleApp(members.filter { it.type.equals("Application", ignoreCase = true) })
                ?: throw IOException("No ARM64/ARM/neutral app package inside bundle")

            val innerAppx = File(stage, "inner_${appMember.fileName.substringAfterLast('/').substringAfterLast('\\')}")
            extractSingleEntry(zf, appMember.fileName, innerAppx)
            val prepared = unpackAppxToLoose(context, innerAppx, bundle.nameWithoutExtension)

            // Overlay scale/language resource packages if present so icons & strings are intact.
            val resMembers = members.filter { it.type.equals("Resource", ignoreCase = true) }
            for (rm in resMembers) {
                val lower = rm.fileName.lowercase(Locale.US)
                // Prefer scale-200/scale-400/en/zh/neutral resource packs (skip unrelated locale packs to keep disk lean).
                if (lower.contains("scale") || lower.contains("en") || lower.contains("zh") || lower.contains("split")) {
                    val resTmp = File(stage, "res_${rm.fileName.substringAfterLast('/').substringAfterLast('\\')}")
                    runCatching {
                        extractSingleEntry(zf, rm.fileName, resTmp)
                        extractZipStrippingSignatures(resTmp, prepared.dir, skipManifest = true)
                    }
                    resTmp.delete()
                }
            }
            return prepared
        }
    }

    private fun extractSingleEntry(zf: ZipFile, wantedPath: String, outFile: File) {
        val norm = wantedPath.replace('\\', '/')
        val entry = zf.entries().asSequence().firstOrNull {
            it.name.replace('\\', '/').equals(norm, ignoreCase = true)
        } ?: throw IOException("Bundle member not found: $wantedPath")
        zf.getInputStream(entry).use { src ->
            FileOutputStream(outFile).use { dst -> src.copyTo(dst, 128 * 1024) }
        }
    }

    private fun extractZipStrippingSignatures(zip: File, destDir: File, skipManifest: Boolean = false) {
        val destCanonical = destDir.canonicalPath.trimEnd('/')
        ZipFile(zip).use { zf ->
            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                val rel = e.name.replace('\\', '/').trimStart('/')
                if (rel.isEmpty() || rel.contains("..")) continue
                val low = rel.lowercase(Locale.US)
                if (low in STRIP_ENTRIES) continue
                if (skipManifest && (low == "appxmanifest.xml" || low.startsWith("appxmetadata/"))) continue
                val out = File(destDir, rel)
                if (!out.canonicalPath.startsWith("$destCanonical/")) continue
                if (e.isDirectory) {
                    out.mkdirs()
                } else {
                    out.parentFile?.mkdirs()
                    zf.getInputStream(e).use { src ->
                        FileOutputStream(out).use { dst -> src.copyTo(dst, 64 * 1024) }
                    }
                }
            }
        }
    }

    /** Clamps `MinVersion` > `10.0.15254.0` down to `10.0.15254.0` so newer UWP/MSIX manifests can register on W10M 15254. */
    private fun patchManifestForW10M(xml: String): String {
        val re = Regex("""(MinVersion\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")""")
        return re.replace(xml) { m ->
            val ver = m.groupValues[2]
            if (compareVersions(ver, OS_VERSION) > 0) "${m.groupValues[1]}$OS_VERSION${m.groupValues[3]}"
            else m.value
        }
    }

    private data class ZipRelease(
        val mainPackage: File?,
        val dependencies: List<File>,
        val cert: File?,
    )

    private fun extractZipRelease(zip: File, stage: File): ZipRelease {
        var mainFile: File? = null
        val deps = mutableListOf<File>()
        var cert: File? = null

        ZipFile(zip).use { zf ->
            val all = zf.entries().asSequence().filter { !it.isDirectory }.toList()
            val pkgs = all.filter {
                val ext = it.name.substringAfterLast('.', "").lowercase(Locale.US)
                ext in setOf("appx", "appxbundle", "msix", "msixbundle", "xap")
            }
            val depEntries = pkgs.filter { it.name.replace('\\', '/').contains("dependenc", ignoreCase = true) }
            val mainEntries = pkgs.filterNot { it.name.replace('\\', '/').contains("dependenc", ignoreCase = true) }

            val chosenMainName = pickBestPackagePath(mainEntries.map { it.name.replace('\\', '/') })
                ?: pickBestPackagePath(pkgs.map { it.name.replace('\\', '/') })
            if (chosenMainName != null) {
                val entry = all.first { it.name.replace('\\', '/').equals(chosenMainName, ignoreCase = true) }
                val out = File(stage, SharedFiles.named(chosenMainName.substringAfterLast('/')))
                zf.getInputStream(entry).use { s -> FileOutputStream(out).use { d -> s.copyTo(d, 128 * 1024) } }
                mainFile = out
            }

            // Pick best architecture for dependency folder (prefer arm64 + arm, skip x86/x64).
            for (entry in depEntries) {
                val norm = entry.name.replace('\\', '/')
                val arch = guessArchFromPath(norm)
                if (arch == "x86" || arch == "x64") continue
                val out = File(stage, "dep_${SharedFiles.named(norm.substringAfterLast('/'))}")
                zf.getInputStream(entry).use { s -> FileOutputStream(out).use { d -> s.copyTo(d, 128 * 1024) } }
                deps += out
            }

            val certEntry = all.firstOrNull {
                val l = it.name.lowercase(Locale.US)
                l.endsWith(".cer") || l.endsWith(".crt")
            }
            if (certEntry != null) {
                val out = File(stage, SharedFiles.named(certEntry.name.replace('\\', '/').substringAfterLast('/')))
                zf.getInputStream(certEntry).use { s -> FileOutputStream(out).use { d -> s.copyTo(d, 64 * 1024) } }
                cert = out
            }
        }
        return ZipRelease(mainFile, deps, cert)
    }

    private fun resolveSystemFrameworkDeps(drive: File, declared: List<String>): MutableList<String> {
        val result = mutableListOf<String>()
        if (declared.isEmpty()) return result
        val xaps = listOf("Programs", "CommonFiles", "Xaps")
            .fold(drive as File?) { acc, n -> acc?.let { WindowsFiles.findChildIgnoreCase(it, n) } }
            ?: return result

        val candidates = mapOf(
            "microsoft.vclibs.140.00" to "Microsoft.VCLibs.14.00.appx",
            "microsoft.vclibs.120.00.phone" to "Microsoft.VCLibs.12.00.Phone.appx",
            "microsoft.net.native.framework.1.1" to "Microsoft.NET.Native.Framework.1.1.appx",
            "microsoft.net.native.framework.1.3" to "Microsoft.NET.Native.Framework.1.3.appx",
            "microsoft.net.native.runtime.1.1" to "Microsoft.NET.Native.Runtime.1.1.appx",
            "microsoft.net.native.runtime.1.3" to "Microsoft.NET.Native.Runtime.1.3.appx",
            "microsoft.net.native.runtime.1.4" to "Microsoft.NET.Native.Runtime.1.4.x.appx",
        )
        for (dep in declared) {
            val fileName = candidates[dep.lowercase(Locale.US)] ?: continue
            val f = WindowsFiles.findChildIgnoreCase(xaps, fileName) ?: continue
            if (f.isFile) result += WindowsFiles.toWindowsPath(drive, f)
        }
        return result
    }

    private fun pickBestBundleApp(apps: List<BundleMember>): BundleMember? {
        fun rank(arch: String): Int = when (arch.lowercase(Locale.US)) {
            "arm64" -> 0
            "arm" -> 1
            "neutral" -> 2
            else -> 99
        }
        return apps.filter { rank(it.arch) < 99 }.minByOrNull { rank(it.arch) }
    }

    private fun pickBestPackagePath(paths: List<String>): String? {
        if (paths.isEmpty()) return null
        fun score(p: String): Int {
            val extScore = when (p.substringAfterLast('.', "").lowercase(Locale.US)) {
                "appxbundle" -> 0
                "msixbundle" -> 1
                "appx" -> 2
                "msix" -> 3
                "xap" -> 4
                else -> 9
            }
            val archScore = when (guessArchFromPath(p)) {
                "arm64" -> 0
                "arm" -> 10
                "neutral", null -> 20
                else -> 100
            }
            return archScore + extScore
        }
        return paths.minByOrNull(::score)
    }

    private fun guessArchFromPath(path: String): String? {
        val low = path.lowercase(Locale.US)
        return when {
            Regex("(^|[^a-z0-9])arm64([^a-z0-9]|$)").containsMatchIn(low) -> "arm64"
            Regex("(^|[^a-z0-9])arm([^a-z0-9]|$)").containsMatchIn(low) -> "arm"
            Regex("(^|[^a-z0-9])(x64|amd64|x86_64)([^a-z0-9]|$)").containsMatchIn(low) -> "x64"
            Regex("(^|[^a-z0-9])(x86|win32)([^a-z0-9]|$)").containsMatchIn(low) -> "x86"
            Regex("(^|[^a-z0-9])neutral([^a-z0-9]|$)").containsMatchIn(low) -> "neutral"
            else -> null
        }
    }

    private fun compareVersions(a: String, b: String): Int {
        val pa = a.split('.').map { it.toIntOrNull() ?: 0 }
        val pb = b.split('.').map { it.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    private fun copyInto(src: File, dir: File): File {
        val dst = WindowsFiles.uniqueFile(dir, src.name)
        src.inputStream().use { s -> dst.outputStream().use { d -> s.copyTo(d, 128 * 1024) } }
        return dst
    }

    private fun writeInitialStatus(context: Context, jobId: String, msg: String) {
        val f = File(statusDir(context), "$jobId.txt")
        val tmp = File(statusDir(context), "$jobId.txt.new")
        tmp.writeText("state=queued\nstep=queued\nhr=0x00000000\nmethod=\nmessage=$msg\n", Charsets.UTF_8)
        tmp.renameTo(f)
    }

    private fun writeJob(context: Context, jobId: String, fields: Map<String, String>) {
        val body = fields.entries.joinToString("\n") { "${it.key}=${it.value}" } + "\n"
        val tmp = File(queueDir(context), "$jobId.job.new")
        val dst = File(queueDir(context), "$jobId.job")
        tmp.writeText(body, Charsets.UTF_8)
        if (!tmp.renameTo(dst)) throw IOException("Could not write install job $jobId")
        writeInitialStatus(context, jobId, "Queued for Windows installer")
        Log.i(TAG, "Queued job $jobId: ${fields["mode"]} ${fields["file"] ?: fields["cert"]}")
    }
}
