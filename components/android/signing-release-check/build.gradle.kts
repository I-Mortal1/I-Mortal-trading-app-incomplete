import java.nio.file.Files

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
// Offline release-transform harness only. No launcher, network permission,
// account access, enrollment code execution or release signing credential.
android {
    namespace = "com.imortal.signingreleasecheck"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.imortal.signingreleasecheck"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1-transform-check-only"
    }
    buildTypes {
        getByName("release") {
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
androidComponents { beforeVariants(selector().withBuildType("debug")) { it.enable = false } }
dependencies { implementation(project(":")) }

// IMORTAL_APK_CONTENT_GUARD_BEGIN
androidComponents.onVariants(androidComponents.selector().withBuildType("release")) { variant ->
    val apkDirectory = variant.artifacts.get(com.android.build.api.artifact.SingleArtifact.APK)
    val capitalized = variant.name.replaceFirstChar { it.uppercase() }
    val archiveAudit = tasks.register("verify${capitalized}ArchiveContent") {
        inputs.dir(apkDirectory)
        outputs.upToDateWhen { false }
        doLast {
            val guardRoot = file(providers.gradleProperty("imortalReleaseGuardRoot").orElse(rootProject.layout.projectDirectory.dir("../..").asFile.absolutePath).get()).canonicalFile
            val checker = guardRoot.resolve("tools/release-hardening/audit-android-build-output.py")
            check(checker.isFile) { "IMORTAL_RELEASE_CONTENT_GUARD_REQUIRED" }
            val reportBase = layout.buildDirectory.dir("reports/imortal-content").get().asFile
            reportBase.mkdirs()
            val reports = Files.createTempDirectory(reportBase.toPath(), "${variant.name}-").toFile()
            providers.exec {
                workingDir(guardRoot)
                commandLine(providers.gradleProperty("imortalReleasePython").orElse("python3").get(), "-I", "-B",
                    "-X", "pycache_prefix=${reports.absolutePath}-cache", checker.absolutePath,
                    "--apk-directory", apkDirectory.get().asFile.absolutePath, "--report-directory", reports.absolutePath)
            }.result.get().assertNormalExitValue()
        }
    }
    tasks.matching { it.name == "assemble$capitalized" }.configureEach { dependsOn(archiveAudit) }
}
// IMORTAL_APK_CONTENT_GUARD_END

// I_Mortal_AAB_CONTENT_GUARD_BEGIN
androidComponents.onVariants(androidComponents.selector().withBuildType("release")) { variant ->
    val bundleFile = variant.artifacts.get(com.android.build.api.artifact.SingleArtifact.BUNDLE)
    val capitalized = variant.name.replaceFirstChar { it.uppercase() }
    val bundleAudit = tasks.register("verify${capitalized}BundleContent") {
        inputs.file(bundleFile)
        outputs.upToDateWhen { false }
        doLast {
            val guardRoot = file(providers.gradleProperty("imortalReleaseGuardRoot").orElse(rootProject.layout.projectDirectory.dir("../..").asFile.absolutePath).get()).canonicalFile
            val checker = guardRoot.resolve("tools/release-hardening/audit-android-bundle.py")
            check(checker.isFile) { "I_Mortal_BUNDLE_CONTENT_GUARD_REQUIRED" }
            val reportBase = layout.buildDirectory.dir("reports/imortal-bundle-content").get().asFile
            reportBase.mkdirs()
            val reports = Files.createTempDirectory(reportBase.toPath(), "${variant.name}-").toFile()
            providers.exec {
                workingDir(guardRoot)
                commandLine(providers.gradleProperty("imortalReleasePython").orElse("python3").get(), "-I", "-B",
                    "-X", "pycache_prefix=${reports.absolutePath}-cache", checker.absolutePath,
                    "--bundle", bundleFile.get().asFile.absolutePath, "--report", reports.resolve("content.json").absolutePath)
            }.result.get().assertNormalExitValue()
        }
    }
    tasks.matching { it.name == "bundle$capitalized" }.configureEach { dependsOn(bundleAudit) }
}
// I_Mortal_AAB_CONTENT_GUARD_END
