pluginManagement {
    repositories {
        // Keep the JVM plugin marker on the portal. Resolve the Kotlin
        // implementation and its imported BOM directly from Maven Central.
        exclusiveContent {
            forRepository { mavenCentral() }
            filter { includeGroup("org.jetbrains.kotlin") }
        }
        gradlePluginPortal()
    }
}

rootProject.name = "q-periapt-installed-consumer"
