import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "SOCKS5/SOCKS4 proxy server add-on for ZAP that inspects and captures TCP traffic (with UDP relay)."

val automationAddonJar = providers.gradleProperty("automationAddonJar").getOrElse(
    "${System.getProperty("user.home")}/.ZAP/plugin/automation-beta-0.62.0.zap",
)

zapAddOn {
    addOnName.set("Crimson Socks")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonsocks")
        extensions {
            register("com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks")
            register("com.crimsonwall.crimsonsocks.af.ExtensionCrimsonSocksAutomation") {
                classnames {
                    allowed.set(listOf("com.crimsonwall.crimsonsocks.af"))
                }
                dependencies {
                    addOns {
                        register("automation") {
                            version.set(">= 0.62.0")
                        }
                    }
                }
            }
        }
        dependencies {
            addOns {
                register("network") {
                    version.set(">= 0.27.0")
                }
            }
        }
    }

    apiClientGen {
        api.set("com.crimsonwall.crimsonsocks.api.CrimsonSocksAPI")
        messages.set(file("src/main/resources/com/crimsonwall/crimsonsocks/resources/Messages.properties"))
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly(libs.zap)
    // Netty: codec/handler are provided by the network add-on at runtime -> compileOnly.
    compileOnly(libs.netty.handler)
    compileOnly(libs.netty.codec)
    compileOnly(libs.netty.codec.http2)
    // SOCKS codecs are NOT bundled by ZAP -> ship only codec-socks classes (not its transitive
    // deps like netty-buffer/netty-transport/netty-common which the network add-on provides).
    implementation(libs.netty.codec.socks) {
        exclude(group = "io.netty", module = "netty-common")
        exclude(group = "io.netty", module = "netty-buffer")
        exclude(group = "io.netty", module = "netty-transport")
        exclude(group = "io.netty", module = "netty-codec")
        exclude(group = "io.netty", module = "netty-handler")
    }
    compileOnly(libs.bnd.annotation)
    compileOnly(libs.findbugs.annotations)
    compileOnly(files(automationAddonJar))

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    // The network add-on gives these at run time. The tests need them on their class path.
    testImplementation(libs.netty.handler)
    testImplementation(libs.netty.codec)
    testImplementation(libs.netty.codec.http2)
    testImplementation(libs.zap)
}

tasks.test {
    useJUnitPlatform()
    // Use a throwaway home. The tests must not change the real ZAP home of the user.
    val zapTestHome = layout.buildDirectory.dir("test-zap-home").get().asFile
    systemProperty("user.home", zapTestHome.absolutePath)
    systemProperty("java.awt.headless", "true")
    doFirst { zapTestHome.mkdirs() }
}

configure<com.diffplug.gradle.spotless.SpotlessExtension> {
    java {
        // Override the default ZAP license header with our own.
        clearSteps()
        licenseHeader(
            """
            /*
             * CrimsonSocks - SOCKS5 proxy server for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026.
             *
             * Licensed under the Apache License, Version 2.0 (the "License");
             * you may not use this file except in compliance with the License.
             * You may obtain a copy of the License at
             *
             *     http://www.apache.org/licenses/LICENSE-2.0
             *
             * Unless required by applicable law or agreed to in writing, software
             * distributed under the License is distributed on an "AS IS" BASIS,
             * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
             * See the License for the specific language governing permissions and
             * limitations under the License.
             */
            """.trimIndent(),
        )
    }
}

// Optional MCP support. ZAP loads it only when the MCP add-on is present.
// The MCP add-on file: the property, then the ZAP home, then the copy beside Crimson Assist.
val mcpAddonJar =
    listOfNotNull(
        providers.gradleProperty("mcpAddonJar").orNull,
        "${System.getProperty("user.home")}/.ZAP/plugin/mcp-alpha-0.5.0.zap",
        "../crimsonassist/libs/mcp-alpha-0.5.0.zap",
    ).map { file(it) }.let { files -> files.firstOrNull { it.isFile } ?: files.last() }

if (mcpAddonJar.isFile) {
    zapAddOn {
        manifest {
            extensions {
                register("com.crimsonwall.crimsonsocks.mcp.ExtensionCrimsonSocksMcp") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsonsocks.mcp"))
                    }
                    dependencies {
                        addOns {
                            register("mcp") {
                                version.set(">= 0.5.0")
                            }
                        }
                    }
                }
            }
        }
    }
    dependencies {
        "compileOnly"(files(mcpAddonJar))
    }
} else {
    logger.warn("MCP tools are NOT in this build. Use -PmcpAddonJar=<path of the mcp add-on file>.")
    sourceSets.named("main") {
        java.exclude("com/crimsonwall/crimsonsocks/mcp/**")
    }
}

// The zaproxy plugin also checks the format of each properties file. Gradle caches and build
// output of each level are not source, for example buildSrc/.gradle in a fresh copy.
spotless {
    format("properties") {
        targetExclude(
            "**/Messages_*_*.properties",
            "**/gradle.properties",
            "**/gradle-wrapper.properties",
            "**/.gradle/**",
            "**/build/**",
        )
    }
}
