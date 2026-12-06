package io.yaazhi.forwardsecrecy;

import java.security.Security;
import java.util.Map;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import rahasya_ecdh_encryption.Crypto;
import rahasya_ecdh_encryption.ECDHCryptoUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class LegacyJavaJarTest {
    @ParameterizedTest
    @ValueSource(strings = {"ecc", "x25519"})
    @SuppressWarnings("deprecation")
    void historicalLibraryEntryPointsInteroperate(String curve) {
        Security.addProvider(new BouncyCastleProvider());

        String expiry = ECDHCryptoUtils.GetDate(1);
        Map<String, String> sender = ECDHCryptoUtils.GenerateKeyMaterial(curve, expiry);
        Crypto legacy = new Crypto();
        Map<String, String> recipient = legacy.GenerateKeyMaterial(curve, expiry);

        String plaintext = "Rahasya legacy Java interoperability";
        String ciphertext = ECDHCryptoUtils.EncryptDataECDH(curve, recipient.get("publicKey"),
                recipient.get("nonce"), expiry, sender, plaintext);
        assertFalse(ciphertext.isEmpty());
        assertEquals(plaintext, legacy.DecryptDataECDH(curve, sender.get("publicKey"),
                sender.get("nonce"), expiry, recipient, ciphertext));
    }
}
