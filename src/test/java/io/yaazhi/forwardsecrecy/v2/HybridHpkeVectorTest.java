package io.yaazhi.forwardsecrecy.v2;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.util.HexFormat;
import org.bouncycastle.crypto.hpke.HPKE;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class HybridHpkeVectorTest {
    // A.5 publishes the ChaCha20 vector. The AES vector uses the same published hybrid
    // shared secret and input with the RFC 9180 key schedule and Node's AES-GCM.
    @ParameterizedTest(name = "hybrid HPKE vector for AEAD {0}")
    @CsvSource({
        "3, a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad"
                + "4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84ded66d43aee6393524db",
        "2, 4c7e11316b5e838edb52ecdb59cb76ea0d2d37d4fc655d0eb465d61abbba4e7d350"
                + "c3e2d271d226ab0739baf485ec45912b20201fbb01c83e82d2b541959cfdac3d67f9999fde9bc8502"
    })
    void matchesHybridHpkeVector(short aead, String ciphertext) throws Exception {
        var hpke = new HPKE(HPKE.mode_base, HPKE.kem_MLKEM768_X25519,
                HPKE.kdf_HKDF_SHA256, aead);
        var hex = HexFormat.of();
        var recipient = hpke.deriveKeyPair(hex.parseHex("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0"));
        byte[] info = hex.parseHex("34663634363532303666366532303631323034373732363536333639363136653230353537323665");
        byte[] senderSeed = hex.parseHex("c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fa"
                + "d4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3");
        byte[] plaintext = hex.parseHex("343236353631373537343739323036393733323037343732373537343638326332"
                + "30373437323735373436383230363236353631373537343739");
        var context = hpke.setupBaseS(recipient.getPublic(), info, senderSeed);
        byte[] aad = hex.parseHex("436f756e742d30");
        assertArrayEquals(hex.parseHex(ciphertext), context.seal(aad, plaintext));
        assertArrayEquals(plaintext, hpke.setupBaseR(context.getEncapsulation(), recipient, info)
                .open(aad, hex.parseHex(ciphertext)));
    }
}
