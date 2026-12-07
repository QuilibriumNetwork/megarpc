plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "megarpc.privateclient"
    compileSdk = 36
    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    packaging {
        resources {
            excludes += setOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/DEPENDENCIES",
                "META-INF/DISCLAIMER",
                "META-INF/FastDoubleParser-*",
                "META-INF/INDEX.LIST",
                "META-INF/io.netty.versions.properties",
            )
        }
    }
}

dependencies {
    // the generated bindings call the Rust library through JNA, and its async calls are suspend
    // functions
    api("net.java.dev.jna:jna:5.19.1@aar")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    // 4.x: 5.x needs compileSdk 37, beyond what Android Gradle plugin 8.13 supports
    api("com.squareup.okhttp3:okhttp:4.12.0")

    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("junit:junit:4.13.2")
    // an SDK built on OkHttp, unchanged
    // web3j 4.12 (6.x brings OkHttp 5, which needs compileSdk 37; 5.x brings Jackson 3, which
    // Android can't dex at minSdk 24), without its AWS KMS signer
    androidTestImplementation("org.web3j:core:4.12.3") { exclude(group = "software.amazon.awssdk") }
    // web3j logs through SLF4J and leaves the binding to the app
    androidTestImplementation("org.slf4j:slf4j-nop:2.0.17")
}
