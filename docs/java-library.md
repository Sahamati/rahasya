# Legacy Java ECDH library

`rahasya_ecc25519_x25519.jar` provides the in-process `rahasya_ecdh_encryption.ECDHCryptoUtils` API for legacy ECC and X25519 integrations. The deprecated `rahasya_ecdh_encryption.Crypto` instance facade is also available for callers of the historical binary. The library preserves the legacy payload format. Use the [v2 migration guide](v2-migration.md) for new integrations or when moving existing clients to v2.

## Build or download

Download the library JAR from a [GitHub release](https://github.com/Sahamati/rahasya/releases), or build it from the repository root with JDK 27.

```sh
./gradlew legacyJavaJar
```

The task writes `build/libs/rahasya_ecc25519_x25519.jar`. Its class files target Java 8. The separate executable service JAR starts with `java -jar build/libs/forwardsecrecy.jar` and uses Java 27. Gradle's `assemble` and `build` tasks produce both files.

## Embed the library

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
