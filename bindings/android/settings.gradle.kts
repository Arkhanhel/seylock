// SPDX-License-Identifier: MPL-2.0
// SPDX-FileCopyrightText: 2025-2026 Yurii Arkhanhelskyi
pluginManagement {
    repositories {
        google()
        // Google's mirror of Maven Central first: Maven Central answers
        // CI runners with 429 Too Many Requests at times. Same artifacts;
        // mavenCentral() stays as the fallback.
        maven("https://maven-central.storage-download.googleapis.com/maven2/")
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        // Google's mirror of Maven Central first: Maven Central answers
        // CI runners with 429 Too Many Requests at times. Same artifacts;
        // mavenCentral() stays as the fallback.
        maven("https://maven-central.storage-download.googleapis.com/maven2/")
        mavenCentral()
    }
}
rootProject.name = "seylock-android"
include(":seylock")
include(":sample")
