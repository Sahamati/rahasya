package io.yaazhi.forwardsecrecy.v2;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Base64;
import java.util.HexFormat;

import io.yaazhi.forwardsecrecy.service.X25519Service;
import io.yaazhi.forwardsecrecy.service.XCipherService;
import org.junit.jupiter.api.Test;

class V1AgreementVectorTest {
    @Test
    void agreesWithTheCAndNodeVectors() throws Exception {
        var decoder = Base64.getDecoder();
        var shared = decoder.decode(new X25519Service().getSharedSecret(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                HexFormat.of().formatHex(shared));
        byte[] combined = decoder.decode("2OZz6xYAnS6a83WcOZFLQH/0YVcl1vWE+zespfGAWFo=");
        byte[] peerNonce = decoder.decode("WY9hFnr4WLFd9mVvItMIdBjFygVDpPpoi/BZ3Z3lBfY=");
        for (int index = 0; index < combined.length; index++) {
            combined[index] ^= peerNonce[index];
        }
        byte[] derived = decoder.decode(new XCipherService().getSessionKey(shared, combined));
        assertEquals("3b434ed3f93ce5ef1115a89955a50c0fa3ef09f449a842fed3bf81c2939f4261",
                HexFormat.of().formatHex(derived));
    }
}
