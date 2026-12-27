pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        exclusiveContent {
            forRepository {
                maven(url = "https://maven-central.storage-download.googleapis.com/maven2")
            }
            filter {
                includeModule("org.robolectric", "android-all-instrumented")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "BootFI"
include(":app")
