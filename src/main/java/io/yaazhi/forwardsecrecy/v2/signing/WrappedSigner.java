package io.yaazhi.forwardsecrecy.v2.signing;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import tools.jackson.databind.json.JsonMapper;

public final class WrappedSigner implements AutoCloseable {
    public static final String ALG = "ML-DSA-87";
    public static final int MAX_PAYLOAD = 1024 * 1024;
    private static final int ITERATIONS = 600000;
    private static final String WRAP_ALG = "PBES2-HS512+A256KW";
    private static final byte[] PREFIX = HexFormat.of().parseHex("3034020100300b060960864801650304031304228020");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final JsonMapper JSON = new JsonMapper();

    public enum Purpose {
        JWS("jws"), DETACHED("detached");

        private final String id;
        Purpose(String id) {
            this.id = id;
        }
    }

    private final MLDSAPrivateKeyParameters key;
    private final MLDSAPublicKeyParameters publicKey;
    private final Purpose purpose;
    private final Jwk jwk;

    private WrappedSigner(MLDSAPrivateKeyParameters key, Purpose purpose, String expectedKid)
            throws GeneralSecurityException {
        this.key = key;
        this.purpose = purpose;
        publicKey = key.getPublicKeyParameters();
        jwk = describe(publicKey);
        require(jwk.kid().equals(expectedKid));
    }

    private static Jwk describe(MLDSAPublicKeyParameters publicKey) throws GeneralSecurityException {
        byte[] raw = publicKey.getEncoded();
        var hash = MessageDigest.getInstance("SHA-512");
        hash.update((ALG + "\n").getBytes(US_ASCII));
        String kid = encode(hash.digest(raw));
        return new Jwk("AKP", ALG, encode(raw), kid, "sig");
    }

    public static Jwk provisionFile(Path secretPath, Path wrappedPath, Purpose purpose)
            throws IOException, GeneralSecurityException {
        byte[] secret = read(secretPath, 1024);
        byte[] seed = new byte[32];
        byte[] salt = new byte[16];
        byte[] nonce = new byte[12];
        byte[] cek = new byte[32];
        byte[] privateInfo = Arrays.copyOf(PREFIX, 54);
        byte[] kek = null;
        try {
            require(secret.length >= 32);
            RANDOM.nextBytes(seed);
            RANDOM.nextBytes(salt);
            RANDOM.nextBytes(nonce);
            RANDOM.nextBytes(cek);
            String protectedHeader = header(purpose, salt);
            System.arraycopy(seed, 0, privateInfo, PREFIX.length, seed.length);
            var key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed);
            Jwk jwk;
            try {
                jwk = describe(key.getPublicKeyParameters());
            } finally {
                key.destroy();
            }
            kek = derive(secret, salt);
            var wrap = Cipher.getInstance("AESWrap");
            wrap.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"));
            byte[] wrappedCek = wrap.doFinal(cek);
            var aead = Cipher.getInstance("AES/GCM/NoPadding");
            aead.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, nonce));
            aead.updateAAD(protectedHeader.getBytes(US_ASCII));
            byte[] ciphertext = aead.doFinal(privateInfo);
            String jwe = String.join(".", protectedHeader, encode(wrappedCek), encode(nonce),
                    encode(Arrays.copyOf(ciphertext, 54)), encode(Arrays.copyOfRange(ciphertext, 54, 70)));
            var options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            var permissions = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
            try (var file = wrappedPath.getFileSystem().supportedFileAttributeViews().contains("posix")
                    ? Files.newByteChannel(wrappedPath, options, permissions)
                    : Files.newByteChannel(wrappedPath, options)) {
                ByteBuffer output = US_ASCII.encode(jwe);
                while (output.hasRemaining()) file.write(output);
            }
            return jwk;
        } finally {
            clear(secret);
            clear(seed);
            clear(cek);
            clear(privateInfo);
            clear(kek);
        }
    }

    public static WrappedSigner openFiles(Path keyPath, Path secretPath, Purpose purpose, String expectedKid) {
        byte[] secret = null;
        try {
            secret = read(secretPath, 1024);
            return open(new String(read(keyPath, 512), US_ASCII), secret, purpose, expectedKid);
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException("Could not unlock Rahasya " + purpose.id + " signing key");
        } finally {
            clear(secret);
        }
    }

    public static WrappedSigner open(String wrappedKey, byte[] secret, Purpose purpose, String expectedKid) {
        byte[] kek = null;
        byte[] cek = null;
        byte[] privateInfo = null;
        byte[] seed = null;
        MLDSAPrivateKeyParameters key = null;
        try {
            require(wrappedKey.length() <= 512 && secret.length >= 32 && secret.length <= 1024);
            String[] parts = wrappedKey.split("\\.", -1);
            require(parts.length == 5);
            String header = new String(decode(parts[0], 1, 256), US_ASCII);
            byte[] salt = decode(JSON.readTree(header).required("p2s").asString(), 16, 16);
            require(parts[0].equals(header(purpose, salt)));
            byte[] wrappedCek = decode(parts[1], 40, 40);
            byte[] nonce = decode(parts[2], 12, 12);
            byte[] ciphertext = Arrays.copyOf(decode(parts[3], 54, 54), 70);
            System.arraycopy(decode(parts[4], 16, 16), 0, ciphertext, 54, 16);
            kek = derive(secret, salt);
            var wrap = Cipher.getInstance("AESWrap");
            wrap.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"));
            cek = wrap.doFinal(wrappedCek);
            var aead = Cipher.getInstance("AES/GCM/NoPadding");
            aead.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, nonce));
            aead.updateAAD(parts[0].getBytes(US_ASCII));
            privateInfo = aead.doFinal(ciphertext);
            require(privateInfo.length == 54 && Arrays.equals(privateInfo, 0, 22, PREFIX, 0, 22));
            seed = Arrays.copyOfRange(privateInfo, 22, 54);
            key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed);
            return new WrappedSigner(key, purpose, expectedKid);
        } catch (GeneralSecurityException | RuntimeException e) {
            if (key != null) key.destroy();
            throw new IllegalArgumentException("Could not unlock Rahasya signing key");
        } finally {
            clear(kek);
            clear(cek);
            clear(privateInfo);
            clear(seed);
        }
    }

    public Jwk jwk() {
        return jwk;
    }

    public String signJws(byte[] payload) {
        require(purpose == Purpose.JWS && payload.length <= MAX_PAYLOAD);
        String input = jwsHeader() + "." + encode(payload);
        return input + "." + encode(sign(input.getBytes(US_ASCII)));
    }

    public Detached signDetached(byte[] payload) {
        require(purpose == Purpose.DETACHED && payload.length <= MAX_PAYLOAD);
        return new Detached(ALG, jwk.kid(), encode(sign(payload)));
    }

    public boolean verifyJws(String token) {
        try {
            require(purpose == Purpose.JWS && token.length() <= 1410000);
            String[] parts = token.split("\\.", -1);
            require(parts.length == 3 && parts[0].equals(jwsHeader()));
            decode(parts[1], 0, MAX_PAYLOAD);
            return verify((parts[0] + "." + parts[1]).getBytes(US_ASCII), parts[2]);
        } catch (RuntimeException e) {
            return false;
        }
    }

    public boolean verifyDetached(byte[] payload, Detached signature) {
        try {
            return purpose == Purpose.DETACHED && payload.length <= MAX_PAYLOAD && ALG.equals(signature.alg())
                    && jwk.kid().equals(signature.kid()) && verify(payload, signature.signature());
        } catch (RuntimeException e) {
            return false;
        }
    }

    private String jwsHeader() {
        return encode(("{\"alg\":\"" + ALG + "\",\"kid\":\"" + jwk.kid() + "\"}").getBytes(US_ASCII));
    }

    private static String header(Purpose purpose, byte[] salt) {
        String header = "{\"alg\":\"" + WRAP_ALG + "\",\"enc\":\"A256GCM\",\"typ\":\"rahasya-ml-dsa-87-"
                + purpose.id + "-key\",\"p2s\":\"" + encode(salt) + "\",\"p2c\":" + ITERATIONS + "}";
        return encode(header.getBytes(US_ASCII));
    }

    private static byte[] derive(byte[] secret, byte[] salt) {
        byte[] kdfSalt = Arrays.copyOf((WRAP_ALG + "\0").getBytes(US_ASCII), WRAP_ALG.length() + 1 + salt.length);
        System.arraycopy(salt, 0, kdfSalt, WRAP_ALG.length() + 1, salt.length);
        var pbkdf = new PKCS5S2ParametersGenerator(new SHA512Digest());
        pbkdf.init(secret, kdfSalt, ITERATIONS);
        return ((KeyParameter) pbkdf.generateDerivedParameters(256)).getKey();
    }

    private byte[] sign(byte[] input) {
        var signer = new MLDSASigner();
        signer.init(true, new ParametersWithRandom(key, RANDOM));
        signer.update(input, 0, input.length);
        try {
            return signer.generateSignature();
        } catch (CryptoException e) {
            throw new IllegalStateException("Rahasya signing failed");
        }
    }

    private boolean verify(byte[] input, String signature) {
        var verifier = new MLDSASigner();
        verifier.init(false, publicKey);
        verifier.update(input, 0, input.length);
        return verifier.verifySignature(decode(signature, 4627, 4627));
    }

    @Override
    public void close() {
        key.destroy();
    }

    private static byte[] read(Path path, int max) throws IOException {
        try (var stream = Files.newInputStream(path)) {
            byte[] bytes = stream.readNBytes(max + 1);
            if (bytes.length > max) {
                clear(bytes);
                throw new IOException("Signing file exceeds size limit");
            }
            return bytes;
        }
    }

    static byte[] decode(String value, int min, int max) {
        require(value != null && value.length() <= (max * 4 + 2) / 3);
        byte[] bytes = Base64.getUrlDecoder().decode(value);
        require(bytes.length >= min && bytes.length <= max && value.equals(encode(bytes)));
        return bytes;
    }

    private static String encode(byte[] input) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(input);
    }

    private static void require(boolean condition) {
        if (!condition) throw new IllegalArgumentException("Invalid signing input");
    }

    private static void clear(byte[] bytes) {
        if (bytes != null) Arrays.fill(bytes, (byte) 0);
    }

    public record Jwk(String kty, String alg, String pub, String kid, String use) {}
    public record Detached(String alg, String kid, String signature) {}
}
