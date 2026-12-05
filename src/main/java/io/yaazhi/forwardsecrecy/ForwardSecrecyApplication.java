package io.yaazhi.forwardsecrecy;

import java.security.Security;

import io.yaazhi.forwardsecrecy.v2.signing.SigningKeyCommand;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ForwardSecrecyApplication {
    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("signing-key")) {
            System.exit(SigningKeyCommand.run(args));
            return;
        }

        Security.addProvider(new BouncyCastleProvider());
        SpringApplication.run(ForwardSecrecyApplication.class, args);
    }
}
