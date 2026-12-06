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

Both JARs are written to `build/libs/`. Run `./gradlew bootJar` to build the executable alone. Use `gradlew.bat` on Windows.

### Configure and debug the Java service

Use `./gradlew bootRun` to run from source, or launch the executable JAR as shown above. The default service port is 8080. Check [health](http://localhost:8080/actuator/health), open [Swagger UI](http://localhost:8080/swagger-ui.html), or inspect the [OpenAPI document](http://localhost:8080/v3/api-docs).

Set `RAHASYA_CRYPTO_V2_ENABLED=true` and configure `RAHASYA_CRYPTO_V2_TOKEN` with a high-entropy URL-safe bearer credential of at least 32 characters. The service listens for v2 requests when the flag is enabled. Send `Authorization: Bearer <token>` with each request. For a local setup, use a disposable token and run:

```sh
export RAHASYA_CRYPTO_V2_ENABLED=true
export RAHASYA_CRYPTO_V2_TOKEN="$(openssl rand -hex 32)"
./gradlew bootRun
```

From a client that has the same token, check `GET /crypto/v2/capabilities` to see the active profiles. A disabled pilot does not register the routes. For signing, use the separate credential and mounted key configuration in the [signing guide](signing-v2.md#java-service-and-docker).

The service loads suite policy on startup. For example, this Spring configuration keeps ML-KEM-1024 as the default and enables X-Wing for `partner-a` with standalone X25519 available there for decryption.

```yaml
rahasya:
  crypto:
    v2:
      policy:
        defaults:
          encrypt: [rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2]
          decrypt: [rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2]
        partners:
          partner-a:
            encrypt: [rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1]
            decrypt:
              - rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1
              - rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1
```

Set `SPRING_CONFIG_ADDITIONAL_LOCATION=file:/absolute/path/to/application.yml` to load this configuration from a file. Partner entries replace both default lists. Omit a list or set it to `[]` to disable that operation. Use an authenticated peer public key and an `expiresAt` within the next hour when registering a descriptor. Recipients retain private keys only in memory during the pilot. Plan to finish pending decryptions before restarting. [Partner migration](../README.md#partner-migration)

To debug startup or a request handler, launch the JAR with a loopback debugger and attach your IDE to port 5005. Set breakpoints in `src/main/java/io/yaazhi/forwardsecrecy/`. This command pauses on launch until the debugger attaches.

```sh
java -agentlib:jdwp=transport=dt_socket,server=y,suspend=y,address=127.0.0.1:5005 \
  -jar build/libs/forwardsecrecy.jar
```

Run `./gradlew test --stacktrace` for the Java suite. Its HTML report is at `build/reports/tests/test/index.html`. To isolate legacy service tests, run `./gradlew test --tests '*X25519ControllerTest'` or `./gradlew test --tests '*ECCControllerTest'`. To debug the embedded library, attach to the consuming JVM and use the sources under `src/legacyJava/java/`.

### Java image

Build from the repository root or pull the image for your release from Docker Hub.

```sh
./gradlew assemble
docker build -t rahasya:local .
docker run --rm --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 rahasya:local
```

The example runs with the pilot disabled. Pass the v2 feature flag and bearer credential when enabling it. The Java image uses a digest-pinned Chainguard Java 27 runtime and runs as UID and GID `65532`. Mount signing configuration and secret files read-only with permissions for that user or group. Use `docker logs <container>` for startup failures and check the listener and health endpoint before sending requests.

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
