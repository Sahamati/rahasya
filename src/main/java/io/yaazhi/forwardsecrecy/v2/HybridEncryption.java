package io.yaazhi.forwardsecrecy.v2;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.springframework.http.HttpStatus.BAD_REQUEST;
import static org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE;
import static org.springframework.http.HttpStatus.CONFLICT;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.Map;
import java.util.HashMap;
import java.util.UUID;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.springframework.web.server.ResponseStatusException;

final class HybridEncryption {
    static final int MAX_PAYLOAD = 1024 * 1024;
    private static final int VERSION = 2;
    private static final int MAX_KEYS = 256;
    private static final Duration KEY_LIFETIME = Duration.ofHours(1);
    private static final byte[] INFO = "Rahasya/crypto/v2".getBytes(US_ASCII);
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9._-]{1,128}");
    private static final Base64.Encoder BASE64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final Clock clock;
    private final SuitePolicy policy;
    private final Map<String, RecipientKey> keys = new HashMap<>();

    HybridEncryption(Clock clock, SuitePolicy policy) {
        this.clock = clock;
        this.policy = policy;
    }

    synchronized KeyDescriptor createKey(KeyRequest request) {
        require(request != null && identifier(request.audience()));
        HpkeSuite suite = HpkeSuite.lookup(request.suite());
        var rules = policy.forAudience(request.audience());
        require(suite != null && (request.publicKey() == null ? rules.decrypt() : rules.encrypt()).contains(suite.id()));
        Instant now = clock.instant();
        keys.values().removeIf(key -> !now.isBefore(key.descriptor().expiresAt()));
        if (keys.size() >= MAX_KEYS) {
            throw new ResponseStatusException(SERVICE_UNAVAILABLE, "Recipient key capacity reached");
        }
        HPKE hpke = suite.newContextFactory();
        AsymmetricCipherKeyPair pair = null;
        byte[] publicKey;
        if (request.publicKey() == null) {
            require(request.expiresAt() == null);
            pair = hpke.generatePrivateKey();
            publicKey = hpke.serializePublicKey(pair.getPublic());
        } else {
            publicKey = decode(request.publicKey(), suite.publicKeyBytes(), suite.publicKeyBytes());
            require(request.expiresAt() != null && now.isBefore(request.expiresAt())
                    && !request.expiresAt().isAfter(now.plus(KEY_LIFETIME)));
        }
        AsymmetricKeyParameter publicParameter;
        try {
            publicParameter = hpke.deserializePublicKey(publicKey);
            // Imported keys must be usable by both components before they enter the catalog.
            if (pair == null) {
                hpke.setupBaseS(publicParameter, INFO);
            }
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw invalidRequest();
        }
        String kid = keyId(suite, publicKey);
        require(!keys.containsKey(kid));
        Instant expiresAt = pair == null ? request.expiresAt() : now.plus(KEY_LIFETIME);
        var descriptor = new KeyDescriptor(kid, suite.id(), suite.keyFormat(), request.audience(), encode(publicKey), expiresAt);
        keys.put(kid, new RecipientKey(descriptor, publicParameter, pair));
        return descriptor;
    }

    KeyDescriptor descriptor(String kid) {
        RecipientKey key = findKey(kid);
        if (key == null) {
            throw new ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "Recipient key unavailable");
        }
        return key.descriptor();
    }

    Envelope encrypt(EncryptRequest request) {
        require(request != null && valid(request.context()));
        require(request.suite() == null || HpkeSuite.lookup(request.suite()) != null);
        var rules = policy.forAudience(request.context().audience());
        if (request.kid() != null) {
            require(identifier(request.kid()));
        }
        RecipientKey key = selectKey(request, rules);
        HpkeSuite suite = HpkeSuite.lookup(key.descriptor().suite());
        byte[] plaintext = decode(request.plaintext(), 0, MAX_PAYLOAD);
        var header = new ProtectedHeader(VERSION, suite.id(), key.descriptor().kid(), request.context(), UUID.randomUUID().toString());
        try {
            var context = suite.newContextFactory().setupBaseS(key.publicKey(), INFO);
            byte[] ciphertext = context.seal(aad(header), plaintext);
            policy.warnOnUse(suite, rules, true);
            return new Envelope(header, encode(context.getEncapsulation()), encode(ciphertext));
        } catch (InvalidCipherTextException e) {
            throw new ResponseStatusException(SERVICE_UNAVAILABLE, "Encryption failed");
        }
    }

    Plaintext decrypt(DecryptRequest request) {
        try {
            require(request != null && request.envelope() != null && valid(request.expectedContext()));
            Envelope envelope = request.envelope();
            ProtectedHeader header = envelope.header();
            require(header != null && header.version() == VERSION
                    && request.expectedContext().equals(header.context()) && identifier(header.messageId()));
            RecipientKey key = findKey(header.kid());
            require(key != null && key.privateKey() != null && key.descriptor().suite().equals(header.suite())
                    && key.descriptor().audience().equals(header.context().audience()));
            var rules = policy.forAudience(key.descriptor().audience());
            require(rules.decrypt().contains(header.suite()));
            HpkeSuite suite = HpkeSuite.lookup(header.suite());
            byte[] enc = decode(envelope.enc(), suite.encapsulationBytes(), suite.encapsulationBytes());
            byte[] ciphertext = decode(envelope.ciphertext(), suite.tagBytes(), MAX_PAYLOAD + suite.tagBytes());
            byte[] plaintext = suite.newContextFactory().setupBaseR(enc, key.privateKey(), INFO).open(aad(header), ciphertext);
            policy.warnOnUse(suite, rules, false);
            return new Plaintext(encode(plaintext));
        } catch (InvalidCipherTextException | IllegalArgumentException | IllegalStateException | ResponseStatusException e) {
            throw new ResponseStatusException(BAD_REQUEST, "Invalid envelope");
        }
    }

    private synchronized RecipientKey findKey(String kid) {
        if (!identifier(kid)) {
            return null;
        }
        Instant now = clock.instant();
        keys.values().removeIf(key -> !now.isBefore(key.descriptor().expiresAt()));
        return keys.get(kid);
    }

    private synchronized RecipientKey selectKey(EncryptRequest request, SuitePolicy.Rules rules) {
        Instant now = clock.instant();
        keys.values().removeIf(key -> !now.isBefore(key.descriptor().expiresAt()));
        return keys.values().stream().filter(key -> {
            var descriptor = key.descriptor();
            return descriptor.audience().equals(request.context().audience())
                    && (request.kid() == null || request.kid().equals(descriptor.kid()))
                    && (request.suite() == null || request.suite().equals(descriptor.suite()))
                    && rules.encrypt().contains(descriptor.suite());
        }).min(Comparator.<RecipientKey>comparingInt(key -> rules.encrypt().indexOf(key.descriptor().suite()))
                .thenComparing(key -> key.descriptor().expiresAt(), Comparator.reverseOrder())
                .thenComparing(key -> key.descriptor().kid()))
                .orElseThrow(() -> new ResponseStatusException(CONFLICT, "No permitted recipient key"));
    }

    private static byte[] aad(ProtectedHeader header) {
        Context context = header.context();
        return String.join("\n", Integer.toString(header.version()), header.suite(), header.kid(),
                context.transaction(), context.audience(), context.purpose(), header.messageId()).getBytes(US_ASCII);
    }

    private static String keyId(HpkeSuite suite, byte[] publicKey) {
        try {
            MessageDigest hash = MessageDigest.getInstance(suite.kidDigest());
            hash.update((suite.id() + "\n").getBytes(US_ASCII));
            return encode(hash.digest(publicKey));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] decode(String value, int min, int max) {
        require(value != null && value.length() <= (max * 4 + 2) / 3);
        try {
            byte[] bytes = DECODER.decode(value);
            require(bytes.length >= min && bytes.length <= max && value.equals(encode(bytes)));
            return bytes;
        } catch (IllegalArgumentException e) {
            throw invalidRequest();
        }
    }

    private static String encode(byte[] bytes) {
        return BASE64.encodeToString(bytes);
    }

    private static boolean valid(Context context) {
        return context != null && identifier(context.transaction())
                && identifier(context.audience()) && identifier(context.purpose());
    }

    private static boolean identifier(String value) {
        return value != null && IDENTIFIER.matcher(value).matches();
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw invalidRequest();
        }
    }

    private static ResponseStatusException invalidRequest() {
        return new ResponseStatusException(BAD_REQUEST, "Invalid crypto request");
    }

    private record RecipientKey(KeyDescriptor descriptor, AsymmetricKeyParameter publicKey,
                                AsymmetricCipherKeyPair privateKey) {}

    public record KeyRequest(String suite, String audience, String publicKey, Instant expiresAt) {}
    public record KeyDescriptor(String kid, String suite, String keyFormat, String audience,
                                String publicKey, Instant expiresAt) {}
    public record Context(String transaction, String audience, String purpose) {}
    public record ProtectedHeader(int version, String suite, String kid, Context context, String messageId) {}
    public record Envelope(ProtectedHeader header, String enc, String ciphertext) {}
    public record EncryptRequest(String suite, String kid, Context context, String plaintext) {}
    public record DecryptRequest(Envelope envelope, Context expectedContext) {}
    public record Plaintext(String plaintext) {}
}
