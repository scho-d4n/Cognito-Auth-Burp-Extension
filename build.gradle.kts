plugins {
    id("java")
}

group = "ptp.burp.extensions"
version = "1.0"

repositories {
    mavenLocal()
    mavenCentral()
}

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.12")
}

tasks.jar {
    archiveFileName.set("CognitoAuth.jar")
}
