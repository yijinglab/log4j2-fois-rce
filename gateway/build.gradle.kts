plugins {
    application
}

repositories {
    mavenCentral()
}

val log4jVersion: String = (project.findProperty("log4jVersion") as? String) ?: "2.24.3"

dependencies {
    implementation("org.apache.logging.log4j:log4j-api:$log4jVersion")
    implementation("org.apache.logging.log4j:log4j-core:$log4jVersion")
    // 遗留组件引入的依赖：靶场里它既是"合理的传递依赖"，也是 gadget 库
    implementation("commons-collections:commons-collections:3.2.1")
}

application {
    mainClass.set("io.logrelay.collector.CollectorMain")
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
}
