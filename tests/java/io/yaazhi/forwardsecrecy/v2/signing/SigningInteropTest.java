package io.yaazhi.forwardsecrecy.v2.signing;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

class SigningInteropTest {
    private static final byte[] PAYLOAD = {0, 1, 2, 3, (byte) 255};
    private static final String TOKEN = "test-signing-only-token-0123456789abcd";
    private static final JsonMapper JSON = new JsonMapper();

    @TempDir
    Path directory;

    @Test
    void exchangesSignaturesAcrossAvailablePeers() throws Exception {
        List<String> node = nodePeer();
        var peers = new ArrayList<List<String>>();
        peers.add(node);
        for (String variable : List.of("RAHASYA_C_SIGNING_PEER", "RAHASYA_RUST_V2_INTEROP")) {
            String peer = System.getenv(variable);
            if (peer != null && !peer.isBlank()) peers.add(List.of(peer));
        }
        for (String purpose : List.of("jws", "detached")) {
            var files = provision(node, purpose);
            boolean isJws = purpose.equals("jws");
            var keyPurpose = isJws ? WrappedSigner.Purpose.JWS : WrappedSigner.Purpose.DETACHED;
            try (var signer = WrappedSigner.openFiles(files.key(), files.secret(), keyPurpose, files.kid())) {
                String signature = isJws ? signer.signJws(PAYLOAD) : signer.signDetached(PAYLOAD).signature();
                for (var peer : peers) {
                    run(peer, purpose, files, "verify", signature);
                    String incoming = run(peer, purpose, files, "sign", null);
                    assertTrue(isJws ? signer.verifyJws(incoming) : signer.verifyDetached(PAYLOAD,
                            new WrappedSigner.Detached(WrappedSigner.ALG, files.kid(), incoming)));
                }
                assertEquals(86, signer.jwk().kid().length());
            }
            assertThrows(IllegalStateException.class,
                    () -> WrappedSigner.openFiles(files.key(), files.secret(), keyPurpose, "wrong-kid"));
            assertThrows(IllegalStateException.class, () -> WrappedSigner.openFiles(files.key(), files.secret(),
                    isJws ? WrappedSigner.Purpose.DETACHED : WrappedSigner.Purpose.JWS, files.kid()));
        }
    }

    @Test
    void javaProvisionedKeysOpenInNodeAndC() throws Exception {
        List<String> node = nodePeer();
        var secret = writeSecret("detached");
        var key = directory.resolve("detached.jwe");
        var jwk = WrappedSigner.provisionFile(secret, key, WrappedSigner.Purpose.DETACHED);
        var files = new KeyFiles(key, secret, jwk.kid());
        assertThrows(java.nio.file.FileAlreadyExistsException.class,
                () -> WrappedSigner.provisionFile(secret, key, WrappedSigner.Purpose.DETACHED));
        try (var signer = WrappedSigner.openFiles(key, secret, WrappedSigner.Purpose.DETACHED, jwk.kid())) {
            String signature = signer.signDetached(PAYLOAD).signature();
            run(node, "detached", files, "verify", signature);
            String nativePeer = System.getenv("RAHASYA_C_SIGNING_PEER");
            if (nativePeer != null && !nativePeer.isBlank()) {
                run(List.of(nativePeer), "detached", files, "verify", signature);
            }
        }
    }

    @Test
    void httpSigningLoadsBothKeysAtConstructionAndRequiresTheSigningCredential() throws Exception {
        List<String> node = nodePeer();
        var jws = provision(node, "jws");
        var detached = provision(node, "detached");
        assertThrows(IllegalStateException.class, () -> controller(jws, jws));
        var controller = controller(jws, detached);
        try {
            Files.delete(jws.secret());
            Files.delete(detached.secret());
            var http = MockMvcBuilders.standaloneSetup(controller).build();
            http.perform(get("/crypto/v2/signing/jwks")).andExpect(status().isUnauthorized());
            http.perform(get("/crypto/v2/signing/jwks").header("Authorization", "Bearer " + TOKEN))
                    .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.keys[0].kid").value(jws.kid()))
                    .andExpect(jsonPath("$.keys[1].kid").value(detached.kid()));
            String request = "{\"payload\":\"AAECA_8\"}";
            for (String format : List.of("jws", "detached")) {
                var response = http.perform(post("/crypto/v2/" + format + "/sign")
                        .header("Authorization", "Bearer " + TOKEN).contentType("application/json").content(request))
                        .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
                String verificationBody = format.equals("jws") ? response
                        : "{\"payload\":\"AAECA_8\",\"signature\":" + response + "}";
                var verification = http.perform(post("/crypto/v2/" + format + "/verify")
                        .header("Authorization", "Bearer " + TOKEN).contentType("application/json")
                        .content(verificationBody)).andExpect(status().isOk()).andReturn().getResponse();
                assertTrue(JSON.readTree(verification.getContentAsString()).required("valid").asBoolean());
            }
        } finally {
            controller.destroy();
        }
    }

    private List<String> nodePeer() {
        String path = System.getenv("RAHASYA_NODE_SIGNING_PEER");
        assumeTrue(path != null && !path.isBlank(), "Run tests/run.sh to enable the Node signing peer");
        return List.of(System.getenv().getOrDefault("RAHASYA_NODE_EXECUTABLE", "node"), path);
    }

    private KeyFiles provision(List<String> node, String purpose) throws Exception {
        Path secretFile = writeSecret(purpose);
        Path keyFile = directory.resolve(purpose + ".jwe");
        String kid = run(node, purpose, new KeyFiles(keyFile, secretFile, ""), "provision", null);
        return new KeyFiles(keyFile, secretFile, kid);
    }

    private Path writeSecret(String purpose) throws Exception {
        Path secretFile = directory.resolve(purpose + ".secret");
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        try {
            if (secretFile.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.createFile(secretFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } else {
                Files.createFile(secretFile);
            }
            Files.write(secretFile, secret);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
        return secretFile;
    }

    private String run(List<String> peer, String purpose, KeyFiles files, String operation, String input)
            throws Exception {
        var command = new ArrayList<>(peer);
        List<String> paths = List.of(purpose, files.key().toString(), files.secret().toString(), files.kid());
        if (peer.size() == 1) {
            command.addAll(paths);
            command.add(operation);
        } else {
            command.add(operation);
            command.addAll(paths);
        }
        Process process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var writer = process.outputWriter(US_ASCII)) {
                if (input != null) writer.write(input + "\n");
            }
            // All peer outputs consist of at most one compact JWS for the fixed 5-byte fixture.
            String result = new String(process.getInputStream().readNBytes(8192), US_ASCII).stripTrailing();
            assertTrue(process.waitFor(10, TimeUnit.SECONDS));
            assertEquals(0, process.exitValue(), operation + " " + purpose);
            return result;
        } finally {
            process.destroyForcibly();
        }
    }

    private static SigningV2Controller controller(KeyFiles jws, KeyFiles detached) {
        return new SigningV2Controller(TOKEN, jws.key().toString(), jws.secret().toString(), jws.kid(),
                detached.key().toString(), detached.secret().toString(), detached.kid());
    }

    private record KeyFiles(Path key, Path secret, String kid) {}
}
