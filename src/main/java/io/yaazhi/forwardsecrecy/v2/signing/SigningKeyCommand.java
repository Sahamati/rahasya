package io.yaazhi.forwardsecrecy.v2.signing;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import tools.jackson.databind.json.JsonMapper;

public final class SigningKeyCommand {
    private SigningKeyCommand() {}

    public static int run(String[] args) {
        if (args.length != 4 || (!args[1].equals("jws") && !args[1].equals("detached"))) {
            System.err.println("Usage: signing-key <jws|detached> <secret-file> <new-wrapped-key-file>");
            return 1;
        }
        try {
            var purpose = args[1].equals("jws") ? WrappedSigner.Purpose.JWS : WrappedSigner.Purpose.DETACHED;
            var jwk = WrappedSigner.provisionFile(Path.of(args[2]), Path.of(args[3]), purpose);
            System.out.println(new JsonMapper().writeValueAsString(jwk));
            return 0;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            System.err.println("Could not provision Rahasya signing key");
            return 1;
        }
    }
}
