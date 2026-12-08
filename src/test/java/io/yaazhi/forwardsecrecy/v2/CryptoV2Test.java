package io.yaazhi.forwardsecrecy.v2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static java.nio.charset.StandardCharsets.US_ASCII;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "rahasya.crypto.v2.enabled=true",
        "rahasya.crypto.v2.token=" + CryptoV2Test.TOKEN,
        "rahasya.crypto.v2.policy.partners[recipient-b].decrypt[0]=" + CryptoV2Test.CLASSICAL,
        "rahasya.crypto.v2.policy.partners[recipient-c].encrypt[0]=" + CryptoV2Test.HYBRID,
        "rahasya.crypto.v2.policy.partners[recipient-c].decrypt[0]=" + CryptoV2Test.HYBRID,
        "rahasya.crypto.v2.policy.partners[recipient-c].decrypt[1]=" + CryptoV2Test.CLASSICAL
})
class CryptoV2Test {
    static final String HYBRID = "rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1";
    static final String CLASSICAL = "rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1";
    private static final String SUITE = HpkeSuite.ML_KEM_1024.id();
    static final String TOKEN = "test-only-abcdefghijklmnopqrstuvwxyz-0123456789";
    private static final JsonMapper JSON = new JsonMapper();
    private static final String PLAINTEXT = "AAECAw";
    private static final HybridEncryption.Context CONTEXT = new HybridEncryption.Context("txn-123", "recipient-a", "response");

    @LocalServerPort
    private int port;

    @Test
    void reusesRecipientKeyWithFreshEncapsulationAndAuthenticatesHeader() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            request(client, "capabilities", null, false, 401);
            assertEquals(SUITE, request(client, "capabilities", null, true, 200).required("suites").get(0).asString());
            JsonNode key = request(client, "keys", JSON.writeValueAsString(
                    new HybridEncryption.KeyRequest(SUITE, CONTEXT.audience(), null, null)), true, 201);
            String kid = key.required("kid").asString();
            assertEquals(86, kid.length());
            assertEquals(1568, Base64.getUrlDecoder().decode(key.required("publicKey").asString()).length);
            request(client, "keys", JSON.writeValueAsString(
                    new HybridEncryption.KeyRequest(HYBRID, CONTEXT.audience(), null, null)), true, 400);
            assertEquals(key, request(client, "keys/" + kid, null, true, 200));
            String body = JSON.writeValueAsString(new HybridEncryption.EncryptRequest(SUITE, kid, CONTEXT, PLAINTEXT));
            JsonNode first = request(client, "encrypt", body, true, 200);
            JsonNode second = request(client, "encrypt", JSON.writeValueAsString(Map.of(
                    "context", CONTEXT, "plaintext", PLAINTEXT)), true, 200);
            assertEquals(kid, second.required("header").required("kid").asString());
            assertNotEquals(first.required("enc"), second.required("enc"));
            assertNotEquals(first.required("ciphertext"), second.required("ciphertext"));
            assertEquals(1568, Base64.getUrlDecoder().decode(first.required("enc").asString()).length);
            for (JsonNode envelope : new JsonNode[]{first, second}) {
                assertTrue(PLAINTEXT.equals(request(client, "decrypt", openBody(envelope, CONTEXT), true, 200)
                        .required("plaintext").asString()));
            }
            var differentTransaction = new HybridEncryption.Context("different", CONTEXT.audience(), CONTEXT.purpose());
            request(client, "decrypt", openBody(first, differentTransaction), true, 400);
            ((tools.jackson.databind.node.ObjectNode) first.required("header")).put("messageId", "tampered");
            request(client, "decrypt", openBody(first, CONTEXT), true, 400);
            request(client, "encrypt", body.replace(SUITE, "unknown-suite"), true, 400);
            request(client, "encrypt", "{\"nonce\":\"ignored?\"," + body.substring(1), true, 400);
            request(client, "encrypt", "{\"suite\":\"duplicate\"," + body.substring(1), true, 400);
        }
    }

    @Test
    void encryptsToAnImportedPublicKeyWithoutAcquiringItsPrivateKey() {
        Instant instant = Instant.parse("2026-12-04T00:00:00Z");
        Clock clock = Clock.fixed(instant, ZoneOffset.UTC);
        var sender = new HybridEncryption(clock, new SuitePolicy(new SuitePolicy.Settings(null, null)));
        var recipient = new HybridEncryption(clock, new SuitePolicy(new SuitePolicy.Settings(null, null)));
        var owned = recipient.createKey(new HybridEncryption.KeyRequest(SUITE, CONTEXT.audience(), null, null));
        var imported = sender.createKey(new HybridEncryption.KeyRequest(
                SUITE, owned.audience(), owned.publicKey(), owned.expiresAt()));
        assertEquals(owned, imported);
        var envelope = sender.encrypt(new HybridEncryption.EncryptRequest(SUITE, imported.kid(), CONTEXT, PLAINTEXT));
        var request = new HybridEncryption.DecryptRequest(envelope, CONTEXT);
        assertThrows(ResponseStatusException.class, () -> sender.decrypt(request));
        assertTrue(PLAINTEXT.equals(recipient.decrypt(request).plaintext()));
        var other = new HybridEncryption(Clock.fixed(owned.expiresAt(), ZoneOffset.UTC),
                new SuitePolicy(new SuitePolicy.Settings(null, null)));
        assertThrows(ResponseStatusException.class, () -> other.createKey(new HybridEncryption.KeyRequest(
                SUITE, owned.audience(), owned.publicKey(), owned.expiresAt())));
    }

    @Test
    void selectsPerRecipientAndHonorsAnExplicitSuiteConstraint() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            for (String audience : List.of("recipient-b", "recipient-c")) {
                request(client, "keys", JSON.writeValueAsString(new HybridEncryption.KeyRequest(
                        CLASSICAL, audience, null, null)), true, 201);
            }
            request(client, "keys", JSON.writeValueAsString(new HybridEncryption.KeyRequest(
                    HYBRID, "recipient-c", null, null)), true, 201);
            var legacy = new HybridEncryption.Context("txn-1", "recipient-b", "response");
            var upgraded = new HybridEncryption.Context("txn-2", "recipient-c", "response");
            request(client, "encrypt", JSON.writeValueAsString(Map.of(
                    "context", legacy, "plaintext", PLAINTEXT)), true, 409);
            var upgradedEnvelope = request(client, "encrypt", JSON.writeValueAsString(Map.of(
                    "context", upgraded, "plaintext", PLAINTEXT)), true, 200);
            assertEquals(HYBRID, upgradedEnvelope.required("header").required("suite").asString());
            request(client, "encrypt", JSON.writeValueAsString(Map.of(
                    "context", upgraded, "plaintext", PLAINTEXT, "suite", CLASSICAL)), true, 409);
            var details = request(client, "capabilities", null, true, 200).required("suiteDetails");
            assertEquals(CLASSICAL, details.get(2).required("suite").asString());
            assertTrue(details.get(2).required("decryptOnly").asBoolean());
            request(client, "encrypt", JSON.writeValueAsString(Map.of(
                    "context", legacy, "plaintext", PLAINTEXT, "suite", HYBRID)), true, 409);
        }
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void opensPermittedDecryptOnlyEnvelopesAndBlocksNewWrites(CapturedOutput output) throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-12-04T00:00:00Z"), ZoneOffset.UTC);
        var receiver = new HybridEncryption(clock, new SuitePolicy(new SuitePolicy.Settings(
                new SuitePolicy.Rules(List.of(), List.of(CLASSICAL)), null)));
        var owned = receiver.createKey(new HybridEncryption.KeyRequest(CLASSICAL, CONTEXT.audience(), null, null));
        var decode = Base64.getUrlDecoder();
        var encode = Base64.getUrlEncoder().withoutPadding();
        var hpke = HpkeSuite.X25519.newContextFactory();
        var sender = hpke.setupBaseS(hpke.deserializePublicKey(decode.decode(owned.publicKey())),
                "Rahasya/crypto/v2".getBytes(US_ASCII));
        var header = new HybridEncryption.ProtectedHeader(2, CLASSICAL, owned.kid(), CONTEXT, "fixture-message");
        byte[] aad = String.join("\n", "2", CLASSICAL, owned.kid(), CONTEXT.transaction(), CONTEXT.audience(),
                CONTEXT.purpose(), header.messageId()).getBytes(US_ASCII);
        var envelope = new HybridEncryption.Envelope(header, encode.encodeToString(sender.getEncapsulation()),
                encode.encodeToString(sender.seal(aad, decode.decode(PLAINTEXT))));
        assertTrue(PLAINTEXT.equals(receiver.decrypt(new HybridEncryption.DecryptRequest(envelope, CONTEXT)).plaintext()));
        var error = assertThrows(ResponseStatusException.class, () -> receiver.encrypt(
                new HybridEncryption.EncryptRequest(null, owned.kid(), CONTEXT, PLAINTEXT)));
        assertEquals(409, error.getStatusCode().value());
        assertTrue(output.getAll().contains("used suite " + CLASSICAL + " for decrypt-only"));
    }

    @Test
    void rejectsStandaloneX25519InEncryptionPolicy() {
        var rules = new SuitePolicy.Rules(List.of(CLASSICAL), List.of(CLASSICAL));
        assertThrows(IllegalStateException.class, () -> new SuitePolicy(new SuitePolicy.Settings(rules, null)));
        assertThrows(IllegalStateException.class, () -> new SuitePolicy(
                new SuitePolicy.Settings(null, Map.of(CONTEXT.audience(), rules))));
    }

    private static String openBody(JsonNode envelope, HybridEncryption.Context expected) {
        return JSON.writeValueAsString(Map.of("envelope", envelope, "expectedContext", expected));
    }

    private JsonNode request(HttpClient client, String path, String body, boolean authenticate, int status) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/crypto/v2/" + path));
        if (authenticate) {
            request.header("Authorization", "Bearer " + TOKEN);
        }
        if (body != null) {
            request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        }
        var response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(status, response.statusCode(), path);
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
        return JSON.readTree(response.body());
    }
}
