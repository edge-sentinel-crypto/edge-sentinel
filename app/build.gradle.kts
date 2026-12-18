import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Properties
import java.util.zip.GZIPOutputStream

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.hilt)
    alias(libs.plugins.ksp)
}

// Never combine credentials from two sources or silently sign with a template.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.isFile) keystorePropsFile.inputStream().use { load(it) }
}
val signingEnv = mapOf(
    "storeFile" to providers.environmentVariable("EDGE_SENTINEL_STORE_FILE").orNull,
    "storePassword" to providers.environmentVariable("EDGE_SENTINEL_STORE_PASSWORD").orNull,
    "keyAlias" to providers.environmentVariable("EDGE_SENTINEL_KEY_ALIAS").orNull,
    "keyPassword" to providers.environmentVariable("EDGE_SENTINEL_KEY_PASSWORD").orNull,
)
val envPresent = signingEnv.values.any { it != null }
val signingRequested = envPresent || keystorePropsFile.exists()
val credentials = if (envPresent) signingEnv else signingEnv.keys.associateWith { keystoreProps.getProperty(it) }
val signingTemplate = Properties().apply {
    rootProject.file("keystore.properties.template").inputStream().use { load(it) }
}
fun isPlaceholder(value: String?): Boolean {
    if (value.isNullOrBlank()) return true
    val normalized = value.trim().lowercase().filter { it.isLetterOrDigit() }
    return normalized.startsWith("changeme") || normalized.startsWith("replaceme") ||
        normalized.startsWith("your") || normalized.contains("placeholder") ||
        normalized in setOf("password", "password123", "example", "todo", "androiddebugkey") ||
        value.contains("/path/to/") || value.startsWith("<") || value.startsWith("$" + "{")
}
val hasReleaseSigning = signingRequested && !(envPresent && keystorePropsFile.exists()) &&
    credentials.all { (key, value) -> !isPlaceholder(value) && value != signingTemplate.getProperty(key) } &&
    file(credentials.getValue("storeFile")!!).isFile
val requireReleaseSigning = providers.gradleProperty("requireReleaseSigning").map { it.toBooleanStrict() }.orElse(false)
val validateReleaseCredentials by tasks.registering {
    val signed = hasReleaseSigning
    val supplied = signingRequested
    val required = requireReleaseSigning
    doLast {
        check(signed || (!supplied && !required.get())) {
            "Release signing requires a complete, non-placeholder credential set from exactly one source and an existing store."
        }
        if (!signed) logger.lifecycle("Edge Sentinel: unsigned development release only.")
    }
}
tasks.matching { it.name == "preReleaseBuild" }.configureEach { dependsOn(validateReleaseCredentials) }

// AAPT removes one gzip layer and the final .gz suffix. Preserve both the
// original compressed tower bytes and all unrelated assets, including notices.
abstract class PrepareAppAssets : DefaultTask() {
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceDir: DirectoryProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val notices: RegularFileProperty
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction fun prepare() {
        val sourceRoot = sourceDir.get().asFile
        val outputRoot = outputDir.get().asFile
        outputRoot.deleteRecursively()
        outputRoot.mkdirs()
        sourceRoot.walkTopDown().filter { it.isFile }.forEach { source ->
            val relative = source.relativeTo(sourceRoot).path
            val output = outputRoot.resolve(relative)
            output.parentFile.mkdirs()
            if (relative.endsWith(".csv.gz")) {
                GZIPOutputStream(outputRoot.resolve("$relative.gz").outputStream().buffered()).use { gzip ->
                    source.inputStream().buffered().use { it.copyTo(gzip) }
                }
            } else {
                source.copyTo(output)
            }
        }
        val notice = notices.get().asFile
        notice.copyTo(outputRoot.resolve(notice.name))
    }
}

androidComponents.onVariants { variant ->
    val prepareAssets = tasks.register<PrepareAppAssets>("prepare${variant.name.replaceFirstChar { it.uppercase() }}AppAssets") {
        sourceDir.set(layout.projectDirectory.dir("src/main/assets"))
        notices.set(rootProject.layout.projectDirectory.file("THIRD_PARTY_NOTICES.md"))
    }
    variant.sources.assets?.addGeneratedSourceDirectory(prepareAssets, PrepareAppAssets::outputDir)
}

android {
    namespace = "com.bp22intel.edgesentinel"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.bp22intel.edgesentinel"
        minSdk = 26
        targetSdk = 36
        versionCode = 101
        versionName = "2.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // Room schema export for migrations
        ksp {
            arg("room.schemaLocation", "$projectDir/schemas")
        }

        // NDK: build for ARM and x86 (emulator) targets
        ndk {
            abiFilters += listOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64")
        }

        // Native DIAG helper build
        externalNativeBuild {
            cmake {
                arguments += "-DANDROID_STL=none"
            }
        }
    }

    // CMake configuration for the native DIAG helper library
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(credentials.getValue("storeFile")!!)
                storePassword = credentials["storePassword"]
                keyAlias = credentials["keyAlias"]
                keyPassword = credentials["keyPassword"]
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // Only attach a release signing config when credentials are supplied
            // out-of-tree. Otherwise the release build stays unsigned and must be
            // signed manually with a rotated key before any distribution.
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets {
        getByName("main").assets.setSrcDirs(emptyList<File>())
        getByName("androidTest").assets.srcDir(layout.projectDirectory.dir("schemas"))
    }

    androidResources {
        // Preserve bundled tower databases as .csv.gz. Without this, AAPT expands
        // them and strips .gz, while TowerDatabaseManager opens the .gz names.
        noCompress += "gz"
    }
}

kotlin.compilerOptions {
    jvmTarget.set(JvmTarget.JVM_17)
    optIn.add("androidx.compose.material3.ExperimentalMaterial3Api")
}

dependencies {
    // Compose BOM
    val composeBom = platform(libs.compose.bom)
    implementation(composeBom)
    androidTestImplementation(composeBom)

    // Compose UI
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.graphics)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons.extended)
    debugImplementation(libs.compose.ui.tooling)
    debugImplementation(libs.compose.ui.test.manifest)

    // AndroidX Core
    implementation(libs.core.ktx)
    implementation(libs.activity.compose)

    // Lifecycle
    implementation(libs.lifecycle.runtime.compose)
    implementation(libs.lifecycle.viewmodel.compose)
    implementation(libs.lifecycle.service)

    // Navigation
    implementation(libs.navigation.compose)

    // Hilt - Dependency Injection
    implementation(libs.hilt.android)
    ksp(libs.hilt.android.compiler)
    implementation(libs.hilt.navigation.compose)

    // Room - Local Database
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    implementation(libs.sqlite.core)
    implementation(libs.sqlite.framework)
    implementation(libs.sqlite.ktx)
    implementation(libs.sqlcipher.android)
    ksp(libs.room.compiler)

    // WorkManager - Background Processing
    implementation(libs.workmanager.runtime.ktx)
    implementation(libs.workmanager.hilt)
    ksp(libs.hilt.compiler)

    // DataStore - Preferences
    implementation(libs.datastore.preferences)

    // Splash Screen
    implementation(libs.splashscreen)

    // Glance - App Widgets
    implementation(libs.glance.appwidget)
    implementation(libs.glance.material3)

    // OpenStreetMap (osmdroid) - Threat Map view
    implementation(libs.osmdroid.android)

    // Testing
    // Host-only SQL/JSON execution. Never package the JDBC driver in Android artifacts.
    testRuntimeOnly(libs.sqlite.jdbc)
    testImplementation(libs.jvm.json)
    testImplementation(libs.junit)
    testImplementation(libs.coroutines.test)
    androidTestImplementation(libs.test.ext.junit)
    androidTestImplementation(libs.espresso.core)
    androidTestImplementation(libs.compose.ui.test.junit4)
    androidTestImplementation(libs.room.testing)
}
