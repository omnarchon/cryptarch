plugins {
    id("com.android.library")
    id("com.vanniktech.maven.publish")
}

val libraryVersion = providers.gradleProperty("VERSION_NAME").orNull
    ?: error("pass -PVERSION_NAME=<version> (build-aar.sh does, from bindings/Cargo.toml)")

group = "io.github.omnarchon"
version = libraryVersion

android {
    namespace = "dev.cryptarch"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // src/main/kotlin and src/main/jniLibs are filled by build-aar.sh (they are not
    // committed): the generated UniFFI Kotlin and one libcryptarch_uniffi.so per ABI.
}

dependencies {
    // JNA is how the generated Kotlin calls the native library. The AAR form carries
    // the small JNA dispatch library for each Android ABI.
    api("net.java.dev.jna:jna:5.17.0@aar")

    // Instrumented tests (src/androidTest), run on an emulator or device. Not part of the AAR.
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}

mavenPublishing {
    // Upload to the Central Portal, but leave the release for a person to press.
    publishToMavenCentral(automaticRelease = false)
    signAllPublications()

    coordinates("io.github.omnarchon", "cryptarch-android", libraryVersion)

    pom {
        name.set("cryptarch-android")
        description.set(
            "Experimental, unaudited end-to-end encryption (PQXDH + ratchets) with hybrid " +
                "post-quantum protection, for Android. Do not use to protect real people yet."
        )
        inceptionYear.set("2026")
        url.set("https://github.com/omnarchon/cryptarch")
        licenses {
            license {
                name.set("Apache-2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("repo")
            }
            license {
                name.set("MIT")
                url.set("https://opensource.org/license/mit")
                distribution.set("repo")
            }
        }
        developers {
            developer {
                id.set("omnarchon")
                name.set("omnarchon")
                url.set("https://github.com/omnarchon")
            }
        }
        scm {
            url.set("https://github.com/omnarchon/cryptarch")
            connection.set("scm:git:https://github.com/omnarchon/cryptarch.git")
            developerConnection.set("scm:git:ssh://git@github.com/omnarchon/cryptarch.git")
        }
    }
}
