package io.yaazhi.forwardsecrecy.v2;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.springframework.http.HttpStatus.BAD_REQUEST;
import static org.springframework.http.HttpStatus.CONTENT_TOO_LARGE;
import static org.springframework.http.HttpStatus.CREATED;
import static org.springframework.http.HttpStatus.UNAUTHORIZED;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

import java.io.IOException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.List;

import io.yaazhi.forwardsecrecy.v2.HybridEncryption.DecryptRequest;
import io.yaazhi.forwardsecrecy.v2.HybridEncryption.EncryptRequest;
import io.yaazhi.forwardsecrecy.v2.HybridEncryption.Envelope;
import io.yaazhi.forwardsecrecy.v2.HybridEncryption.KeyDescriptor;
import io.yaazhi.forwardsecrecy.v2.HybridEncryption.KeyRequest;
import io.yaazhi.forwardsecrecy.v2.HybridEncryption.Plaintext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

@RestController
@EnableConfigurationProperties(SuitePolicy.Settings.class)
@ConditionalOnProperty(name = "rahasya.crypto.v2.enabled", havingValue = "true")
@RequestMapping(path = "/crypto/v2", produces = APPLICATION_JSON_VALUE)
public class CryptoV2Controller {
    private static final Logger LOG = LoggerFactory.getLogger(CryptoV2Controller.class);
    private static final int MAX_REQUEST_BYTES = 1_500_000;
    private static final JsonMapper JSON = JsonMapper.builder(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(12).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final byte[] credential;
    private final SuitePolicy policy;
    private final HybridEncryption crypto;

    public CryptoV2Controller(@Value("${rahasya.crypto.v2.token:}") String token, SuitePolicy.Settings settings) {
        if (token.length() < 32 || !token.matches("[A-Za-z0-9_-]+")) {
            throw new IllegalStateException("Configure a high-entropy URL-safe Rahasya v2 bearer token");
        }
        credential = ("Bearer " + token).getBytes(UTF_8);
        policy = new SuitePolicy(settings);
        crypto = new HybridEncryption(Clock.systemUTC(), policy);
        LOG.warn("Rahasya v2 pilot enabled. To pause it, set RAHASYA_CRYPTO_V2_ENABLED=false and restart. "
                + "Restarting discards in-memory pilot keys. Remove this temporary flag when release notes announce its retirement.");
    }

    @GetMapping("/capabilities")
    public Capabilities capabilities(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        var suites = policy.suites();
        return new Capabilities(suites.stream().map(HpkeSuite::id).toList(),
                suites.isEmpty() ? null : suites.getFirst().keyFormat(),
                HybridEncryption.MAX_PAYLOAD,
                suites.stream().map(suite -> new SuiteDetails(suite.id(), suite.keyFormat(),
                        suite.encapsulationBytes(), suite.decryptOnly())).toList());
    }

    @PostMapping(path = "/keys", consumes = APPLICATION_JSON_VALUE)
    @ResponseStatus(CREATED)
    public KeyDescriptor createKey(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return crypto.createKey(read(request, KeyRequest.class));
    }

    @GetMapping("/keys/{kid}")
    public KeyDescriptor key(@PathVariable("kid") String kid, HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return crypto.descriptor(kid);
    }

    @PostMapping(path = "/encrypt", consumes = APPLICATION_JSON_VALUE)
    public Envelope encrypt(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return crypto.encrypt(read(request, EncryptRequest.class));
    }

    @PostMapping(path = "/decrypt", consumes = APPLICATION_JSON_VALUE)
    public Plaintext decrypt(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return crypto.decrypt(read(request, DecryptRequest.class));
    }

    private void authorize(HttpServletRequest request, HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        String auth = request.getHeader("Authorization");
        if (auth == null || !MessageDigest.isEqual(credential, auth.getBytes(UTF_8))) {
            response.setHeader("WWW-Authenticate", "Bearer");
            throw new ResponseStatusException(UNAUTHORIZED);
        }
    }

    private static <T> T read(HttpServletRequest request, Class<T> type) {
        try {
            byte[] body = request.getInputStream().readNBytes(MAX_REQUEST_BYTES + 1);
            if (body.length > MAX_REQUEST_BYTES) {
                throw new ResponseStatusException(CONTENT_TOO_LARGE);
            }
            return JSON.readValue(body, type);
        } catch (IOException | JacksonException e) {
            throw new ResponseStatusException(BAD_REQUEST, "Invalid crypto request");
        }
    }

    public record Capabilities(List<String> suites, String keyFormat, int maxPayloadBytes,
                               List<SuiteDetails> suiteDetails) {}
    public record SuiteDetails(String suite, String keyFormat, int encapsulationBytes, boolean decryptOnly) {}
}
