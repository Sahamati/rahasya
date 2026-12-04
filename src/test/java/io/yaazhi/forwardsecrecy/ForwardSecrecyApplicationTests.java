package io.yaazhi.forwardsecrecy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        useMainMethod = SpringBootTest.UseMainMethod.ALWAYS,
        properties = "server.address=127.0.0.1")
class ForwardSecrecyApplicationTests {

    @LocalServerPort
    private int port;

    private final JsonMapper json = new JsonMapper();

    @ParameterizedTest
    @ValueSource(strings = {"/ecc/v1", "/x25519/v1"})
    void preservesRestContract(String path) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            JsonNode sender = request(client, path + "/generateKey", null);
            JsonNode receiver = request(client, path + "/generateKey", null);
            JsonNode senderMaterial = sender.required("KeyMaterial");
            JsonNode receiverMaterial = receiver.required("KeyMaterial");
            JsonNode senderPublicKey = senderMaterial.required("DHPublicKey");
            JsonNode receiverPublicKey = receiverMaterial.required("DHPublicKey");
            assertTrue(senderPublicKey.required("Parameters").isString());
            assertTrue(receiverPublicKey.required("Parameters").isString());
            assertTrue(sender.required("errorInfo").isNull());
            assertTrue(receiver.required("errorInfo").isNull());

            String senderPrivateKey = sender.required("privateKey").asString();
            String receiverPrivateKey = receiver.required("privateKey").asString();
            JsonNode senderSecret = request(client, path + "/getSharedKey", Map.of(
                    "ourPrivateKey", senderPrivateKey, "remotePublicKey", receiverPublicKey.required("KeyValue").asString(),
                    "extraClientField", true));
            JsonNode receiverSecret = request(client, path + "/getSharedKey", Map.of(
                    "ourPrivateKey", receiverPrivateKey, "remotePublicKey", senderPublicKey.required("KeyValue").asString()));
            assertTrue(senderSecret.required("errorInfo").isNull());
            assertTrue(receiverSecret.required("errorInfo").isNull());
            assertTrue(senderSecret.required("key").equals(receiverSecret.required("key")), "Both peers derived the same key");

            // Both keys are freshly generated for this test.
            String senderNonce = Base64.getEncoder().encodeToString(new byte[32]);
            byte[] receiverNonceBytes = new byte[32];
            receiverNonceBytes[31] = 1;
            String receiverNonce = Base64.getEncoder().encodeToString(receiverNonceBytes);
            String data = "Rahasya wire compatibility";
            JsonNode encrypted = request(client, path + "/encrypt", Map.of(
                    "ourPrivateKey", senderPrivateKey, "remoteKeyMaterial", receiverMaterial,
                    "base64YourNonce", senderNonce, "base64RemoteNonce", receiverNonce, "data", data));
            assertTrue(encrypted.required("errorInfo").isNull());
            JsonNode decrypted = request(client, path + "/decrypt", Map.of(
                    "ourPrivateKey", receiverPrivateKey, "remoteKeyMaterial", senderMaterial,
                    "base64YourNonce", receiverNonce, "base64RemoteNonce", senderNonce,
                    "base64Data", encrypted.required("base64Data").asString()));
            assertTrue(decrypted.required("errorInfo").isNull());
            assertEquals(Base64.getEncoder().encodeToString(data.getBytes(StandardCharsets.UTF_8)),
                    decrypted.required("base64Data").asString());
        }
    }

    @Test
    void publishesOpenApiDocument() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            JsonNode docs = request(client, "/v3/api-docs", null);
            assertTrue(docs.required("openapi").asString().startsWith("3."));
            JsonNode paths = docs.required("paths");
            for (String prefix : new String[]{"/ecc/v1", "/x25519/v1"}) {
                assertTrue(paths.required(prefix + "/generateKey").required("get").required("deprecated").asBoolean());
                for (String operation : new String[]{"/getSharedKey", "/encrypt", "/decrypt"}) {
                    assertTrue(paths.required(prefix + operation).required("post").required("deprecated").asBoolean());
                }
            }
        }
    }

    private JsonNode request(HttpClient client, String path, Map<String, ?> payload) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(10));
        if (payload != null) {
            request.header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(payload)));
        }
        var response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), path);
        var deprecation = response.headers().firstValue("Deprecation");
        if (path.startsWith("/ecc/v1/") || path.startsWith("/x25519/v1/")) {
            long timestamp = Instant.parse("2026-12-04T00:00:00Z").getEpochSecond();
            assertEquals("@" + timestamp, deprecation.orElseThrow(), path);
            assertTrue(response.headers().firstValue("Sunset").isEmpty());
        } else {
            assertTrue(deprecation.isEmpty(), path);
        }
        return json.readTree(response.body());
    }
}
