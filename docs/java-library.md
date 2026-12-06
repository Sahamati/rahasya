# Rahasya for Java

## Find the release artifacts

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and expand **Assets**.

| JAR | Use | Runtime |
| --- | --- | --- |
| `forwardsecrecy.jar` | Executable Spring Boot REST service for v2 and legacy v1 | Java 27 |
| `rahasya_ecc25519_x25519.jar` | Embedded library for legacy ECC and X25519 | Java 8-targeted bytecode and a separately installed Bouncy Castle provider |

For an unreleased version, look for the `forwardsecrecy.jar` and `rahasya-legacy-java` artifacts in the **Artifacts** section of a successful [GitHub Actions run](https://github.com/Sahamati/rahasya/actions). The Java Docker image is on [Docker Hub](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags) under the release version without its leading `v`.

## Build and run on amd64 or ARM64

Install JDK 27 for your build host and run the same Gradle commands on amd64 or ARM64. Both architectures use the same JARs. Use a Java runtime for your deployment architecture. The Java Docker image combines Linux amd64 and ARM64 variants under one release tag.

```sh
./gradlew build
java -jar build/libs/forwardsecrecy.jar
```

Both JARs are written to `build/libs/`. Run `./gradlew bootJar` to build the executable alone. Use `gradlew.bat` on Windows. See the [Docker instructions](../README.md#java-image) and [v2 service setup](../README.md#post-quantum-encryption-v2-pilot).

## Legacy Java ECDH library

`rahasya_ecc25519_x25519.jar` provides the in-process `rahasya_ecdh_encryption.ECDHCryptoUtils` API for legacy ECC and X25519 integrations. The deprecated `rahasya_ecdh_encryption.Crypto` instance facade is also available for callers of the historical binary. The library preserves the legacy payload format. Use the [v2 migration guide](v2-migration.md) for new integrations or when moving existing clients to v2.

### Build the library alone

Download the library JAR from a [GitHub release](https://github.com/Sahamati/rahasya/releases), or build it from the repository root with JDK 27.

```sh
./gradlew legacyJavaJar
```

The task writes `build/libs/rahasya_ecc25519_x25519.jar`. Its class files target Java 8. The separate executable service JAR starts with `java -jar build/libs/forwardsecrecy.jar` and uses Java 27. Gradle's `assemble` and `build` tasks produce both files.

### Embed the library

Add the downloaded JAR to the application and declare the Bouncy Castle provider separately. For example, place the JAR in the consuming project's `libs/` directory and add:

```groovy
repositories {
    mavenCentral()
}

dependencies {
    implementation files('libs/rahasya_ecc25519_x25519.jar')
    implementation 'org.bouncycastle:bcprov-jdk18on:1.87'
}
```

Register the provider once at application startup and import the existing API.

```java
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import rahasya_ecdh_encryption.ECDHCryptoUtils;

// At startup, if the application has not already configured BC.
Security.addProvider(new BouncyCastleProvider());
```

The original standalone library was contributed by the TallyEdge team, based on Sahamati's Rahasya code.
