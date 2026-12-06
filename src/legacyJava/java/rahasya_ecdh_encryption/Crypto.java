package rahasya_ecdh_encryption;

import java.util.Map;

/**
 * Compatibility facade for consumers of the historical binary.
 * Use {@link ECDHCryptoUtils} for legacy ECDH operations.
 */
@Deprecated
public class Crypto {
    public Map<String, String> GenerateKeyMaterial(String curve, String expiry) {
        return ECDHCryptoUtils.GenerateKeyMaterial(curve, expiry);
    }

    public String GenerateRandomBase64Nonce() {
        return ECDHCryptoUtils.GenerateRandomBase64Nonce();
    }

    public String GetDate(int hours) {
        return ECDHCryptoUtils.GetDate(hours);
    }

    public String EncryptDataECDH(String curve, String remotePublicKey, String remoteNonce,
            String remoteExpiry, Map<String, String> localKeyMaterial, String plaintext) {
        return ECDHCryptoUtils.EncryptDataECDH(curve, remotePublicKey, remoteNonce,
                remoteExpiry, localKeyMaterial, plaintext);
    }

    public String DecryptDataECDH(String curve, String remotePublicKey, String remoteNonce,
            String remoteExpiry, Map<String, String> localKeyMaterial, String ciphertext) {
        return ECDHCryptoUtils.DecryptDataECDH(curve, remotePublicKey, remoteNonce,
                remoteExpiry, localKeyMaterial, ciphertext);
    }
}
