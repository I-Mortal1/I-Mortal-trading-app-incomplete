pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
// I_Mortal pending OS/package acceptance: deny before project/plugin build tasks.
throw GradleException("I_Mortal_PREBUILD_SECURITY_DENIED")
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "imortal-biometric-login"

include(":device-test")

include(":web-host")

// Non-launchable, unsigned R8 transform acceptance harness.
include(":signing-release-check")
