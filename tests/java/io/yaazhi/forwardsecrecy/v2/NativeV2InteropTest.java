package io.yaazhi.forwardsecrecy.v2;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@Timeout(15)
class NativeV2InteropTest {
    private static final String FIXTURE = "AAECA_8";
    private static final HybridEncryption.Context CONTEXT =
            new HybridEncryption.Context("txn-interop", "interop-recipient", "response");
    private static final HexFormat HEX = HexFormat.of();
    private static final Base64.Encoder BASE64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder BASE64_DECODER = Base64.getUrlDecoder();

    static Stream<Arguments> sealingPeers() {
        return Stream.of("C", "Node").flatMap(peer -> Stream.of(HpkeSuite.ML_KEM_1024, HpkeSuite.XWING)
                .map(suite -> Arguments.of(peer, suite.id())));
    }

    static Stream<Arguments> incomingPeers() {
        return Stream.concat(sealingPeers(), Stream.of(Arguments.of("Node", HpkeSuite.X25519.id())));
    }

    @ParameterizedTest
    @MethodSource("incomingPeers")
    void peerSealsForJava(String peer, String suite) throws Exception {
        var java = service(suite);
        var recipient = java.createKey(new HybridEncryption.KeyRequest(suite, CONTEXT.audience(), null, null));
        Process nativePeer = peer(peer, "seal", suite);
        try (var out = nativePeer.outputWriter(US_ASCII); var in = nativePeer.inputReader(US_ASCII)) {
            write(out, toHex(recipient.publicKey()));
            var header = new HybridEncryption.ProtectedHeader(2, suite, read(in), CONTEXT, read(in));
            var envelope = new HybridEncryption.Envelope(header, toBase64(read(in)), toBase64(read(in)));
            awaitSuccess(nativePeer);
            assertTrue(FIXTURE.equals(java.decrypt(new HybridEncryption.DecryptRequest(envelope, CONTEXT)).plaintext()));
        } finally {
            nativePeer.destroyForcibly();
        }
    }

    @ParameterizedTest
    @MethodSource("sealingPeers")
    void javaSealsForPeer(String peer, String suite) throws Exception {
        var java = service(suite);
        Process nativePeer = peer(peer, "open", suite);
        try (var out = nativePeer.outputWriter(US_ASCII); var in = nativePeer.inputReader(US_ASCII)) {
            String publicKey = toBase64(read(in));
            String nativeKid = read(in);
            var expiresAt = Clock.systemUTC().instant().plusSeconds(300);
            var recipient = java.createKey(new HybridEncryption.KeyRequest(suite, CONTEXT.audience(), publicKey, expiresAt));
            assertEquals(nativeKid, recipient.kid());
            var envelope = java.encrypt(new HybridEncryption.EncryptRequest(suite, nativeKid, CONTEXT, FIXTURE));
            write(out, envelope.header().kid(), envelope.header().messageId(),
                    toHex(envelope.enc()), toHex(envelope.ciphertext()));
            awaitSuccess(nativePeer);
        } finally {
            nativePeer.destroyForcibly();
        }
    }

    private static HybridEncryption service(String suite) {
        var rules = new SuitePolicy.Rules(HpkeSuite.lookup(suite).decryptOnly() ? List.of() : List.of(suite), List.of(suite));
        return new HybridEncryption(Clock.systemUTC(), new SuitePolicy(new SuitePolicy.Settings(rules, null)));
    }

    private static Process peer(String implementation, String mode, String suite) throws IOException {
        boolean isNode = implementation.equals("Node");
        String variable = isNode ? "RAHASYA_NODE_V2_INTEROP" : "RAHASYA_C_V2_INTEROP";
        String entry = System.getenv(variable);
        assumeTrue(entry != null && !entry.isBlank(), () -> "Set " + variable + " to enable this peer");
        var command = new ArrayList<String>();
        if (isNode) {
            command.add(System.getenv().getOrDefault("RAHASYA_NODE_EXECUTABLE", "node"));
        }
        command.addAll(List.of(entry, mode, suite));
        return new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
    }

    private static void write(BufferedWriter out, String... lines) throws IOException {
        for (String line : lines) {
            out.write(line);
            out.write('\n');
        }
        out.flush();
    }

    private static String read(BufferedReader in) throws IOException {
        String line = in.readLine();
        assertNotNull(line, "Native peer exited before sending its output");
        return line;
    }

    private static void awaitSuccess(Process peer) throws InterruptedException {
        assertTrue(peer.waitFor(5, TimeUnit.SECONDS), "Native peer did not finish");
        assertEquals(0, peer.exitValue(), "Native peer reported a cryptographic failure");
    }

    private static String toBase64(String hex) {
        return BASE64.encodeToString(HEX.parseHex(hex));
    }

    private static String toHex(String base64) {
        return HEX.formatHex(BASE64_DECODER.decode(base64));
    }
}
