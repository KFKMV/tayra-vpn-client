plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Подпись выпуска — только из переменных окружения (CI берёт их из секретов, docs/04-build-and-release.md).
// Подстановки отладочного ключа для release нет: без всех четырёх переменных release не собирается, а CI в этом
// случае явно собирает отладочную сборку и пишет предупреждение в журнал.
val releaseSigningEnv = listOf("ANDROID_KEYSTORE_PATH", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS", "ANDROID_KEY_PASSWORD")
val releaseSigning: Map<String, String>? =
    releaseSigningEnv.associateWith { System.getenv(it).orEmpty() }.takeIf { env -> env.values.all { it.isNotEmpty() } }
val releaseSigningMissing = releaseSigningEnv.filter { System.getenv(it).isNullOrEmpty() }

android {
    namespace = "com.tayravpn.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // Имя пакета — навсегда (VPN-system docs/16, «Android», п. 2).
        applicationId = "com.tayravpn.app"
        // Android 10 (API 29) — минимум (VPN-system docs/16): VpnService.isAlwaysOn/isLockdownEnabled есть с него.
        minSdk = 29
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        releaseSigning?.let { env ->
            create("release") {
                storeFile = file(env.getValue("ANDROID_KEYSTORE_PATH"))
                storePassword = env.getValue("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = env.getValue("ANDROID_KEY_ALIAS")
                keyPassword = env.getValue("ANDROID_KEY_PASSWORD")
            }
        }
    }

    // Сжатые .so в APK (docs/04-build-and-release.md, «Размер»): ядро libgojni.so без сжатия — 52 МБ, со сжатием —
    // около 17 МБ, APK arm64 — около 26 МБ вместо 73 МБ (выпуск 0.1.9). Нужно для APK в Telegram-боте (предел загрузки
    // Bot API — 50 МБ, VPN-system docs/16, «APK в Telegram-боте») и для загрузки в сетях, где большой файл обрывается.
    // Цена — установка распаковывает .so на телефон (extractNativeLibs=true, ещё около 70 МБ места).
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    buildTypes {
        release {
            signingConfig = if (releaseSigning != null) signingConfigs.getByName("release") else null
            // Классы gomobile (go.*, com.tayravpn.core.*) Go зовёт через JNI по именам — R8 их не трогает.
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}

// Ядро tayra-core — AAR от gomobile bind (core/, docs/04-build-and-release.md): CI собирает его до APK. Файла нет —
// понятная ошибка с командой сборки, а не APK без ядра.
val coreAar = file("libs/tayra-core.aar")
gradle.taskGraph.whenReady {
    if (!coreAar.isFile && allTasks.any { it.project == project }) {
        throw GradleException(
            "tayra-core AAR is missing: ${coreAar.path}. Build it first (docs/04-build-and-release.md): " +
                "cd core && ./build-aar.sh ../app/android/app/libs/tayra-core.aar",
        )
    }
}

// Release без ключа подписи — понятная ошибка, а не неподписанный APK или APK с отладочным ключом.
gradle.taskGraph.whenReady {
    val releaseTasks = setOf("${project.path}:assembleRelease", "${project.path}:bundleRelease")
    val release = allTasks.any { it.path in releaseTasks }
    if (release && releaseSigning == null) {
        throw GradleException(
            "Release signing is not configured: missing ${releaseSigningMissing.joinToString()} " +
                "(docs/04-build-and-release.md). Build a debug APK instead: flutter build apk --debug",
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation(files("libs/tayra-core.aar"))
    // Нужен коду Pigeon (асинхронный метод моста — suspend).
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    // Кабинет в Trusted Web Activity и запасной Custom Tab (platform/CabinetHost.kt). Apache-2.0; та же версия, что
    // берёт url_launcher_android 6.3.33 (у него зависимость implementation — нашему коду не видна): одна копия в APK.
    implementation("androidx.browser:browser:1.9.0")
    testImplementation("junit:junit:4.13.2")
    // org.json для unit-тестов на JVM: в android.jar тестов он — заглушки (лента, журнал переключений, мост службы).
    testImplementation("org.json:json:20240303")
}

flutter {
    source = "../.."
}
