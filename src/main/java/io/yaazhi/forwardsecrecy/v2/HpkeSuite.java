package io.yaazhi.forwardsecrecy.v2;

import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.hpke.HPKE;

record HpkeSuite(String id, String keyFormat, short kem, short kdf, short aead,
                 int publicKeyBytes, int encapsulationBytes, int tagBytes, String kidDigest,
                 boolean decryptOnly, String warning) {
    static final HpkeSuite ML_KEM_1024 = new HpkeSuite(
            "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2", "mlkem1024-raw",
            HPKE.kem_ML_KEM_1024, HPKE.kdf_HKDF_SHA512, HPKE.aead_AES_GCM256,
            1568, 1568, 16, "SHA-512", false, "draft-based ML-KEM-1024 pilot profile");
    static final HpkeSuite XWING = new HpkeSuite(
            "rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1", "xwing-raw",
            HPKE.kem_MLKEM768_X25519, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256,
            1216, 1120, 16, "SHA-256", false, "draft-based hybrid pilot profile");
    static final HpkeSuite X25519 = new HpkeSuite(
            "rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1", "x25519-raw",
            HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256,
            32, 32, 16, "SHA-256", true, "classical decrypt-only compatibility profile without post-quantum protection");

    private static final Map<String, HpkeSuite> REGISTRY = Map.of(
            ML_KEM_1024.id(), ML_KEM_1024, XWING.id(), XWING, X25519.id(), X25519);

    static HpkeSuite lookup(String id) {
        return id == null ? null : REGISTRY.get(id);
    }

    static List<HpkeSuite> registered() {
        return List.of(ML_KEM_1024, XWING, X25519);
    }

    HPKE newContextFactory() {
        return new HPKE(HPKE.mode_base, kem, kdf, aead);
    }
}
