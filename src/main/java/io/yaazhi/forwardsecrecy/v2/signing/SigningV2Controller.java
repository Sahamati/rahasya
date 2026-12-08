package io.yaazhi.forwardsecrecy.v2.signing;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.springframework.http.HttpStatus.BAD_REQUEST;
import static org.springframework.http.HttpStatus.CONTENT_TOO_LARGE;
import static org.springframework.http.HttpStatus.UNAUTHORIZED;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.List;

import jakarta.annotation.PreDestroy;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

@RestController
@ConditionalOnProperty(name = "rahasya.signing.v2.enabled", havingValue = "true")
@RequestMapping(path = "/crypto/v2", produces = APPLICATION_JSON_VALUE)
public final class SigningV2Controller {
    private static final int MAX_REQUEST = 1_500_000;
    private static final JsonMapper JSON = JsonMapper.builder(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(8).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final byte[] credential;
    private final WrappedSigner jws;
    private final WrappedSigner detached;

    public SigningV2Controller(
            @Value("${rahasya.signing.v2.token:}") String token,
            @Value("${rahasya.signing.v2.jws.key-file:}") String jwsFile,
            @Value("${rahasya.signing.v2.jws.secret-file:}") String jwsSecret,
            @Value("${rahasya.signing.v2.jws.kid:}") String jwsKid,
            @Value("${rahasya.signing.v2.detached.key-file:}") String detachedFile,
            @Value("${rahasya.signing.v2.detached.secret-file:}") String detachedSecret,
            @Value("${rahasya.signing.v2.detached.kid:}") String detachedKid) {
        if (!token.matches("[A-Za-z0-9_-]{32,}")) {
            throw new IllegalStateException("Configure a dedicated Rahasya signing bearer token");
        }
        if (jwsKid.equals(detachedKid)) {
            throw new IllegalStateException("JWS and detached signing require different keys");
        }
        credential = ("Bearer " + token).getBytes(UTF_8);
        jws = WrappedSigner.openFiles(Path.of(jwsFile), Path.of(jwsSecret), WrappedSigner.Purpose.JWS, jwsKid);
        try {
            detached = WrappedSigner.openFiles(Path.of(detachedFile), Path.of(detachedSecret),
                    WrappedSigner.Purpose.DETACHED, detachedKid);
        } catch (RuntimeException e) {
            jws.close();
            throw e;
        }
    }

    @GetMapping("/signing/jwks")
    public Jwks jwks(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return new Jwks(List.of(jws.jwk(), detached.jwk()));
    }

    @PostMapping(path = "/jws/sign", consumes = APPLICATION_JSON_VALUE)
    public Jws signJws(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return new Jws(jws.signJws(payload(read(request, Payload.class).payload())));
    }

    @PostMapping(path = "/jws/verify", consumes = APPLICATION_JSON_VALUE)
    public Verification verifyJws(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return new Verification(jws.verifyJws(read(request, Jws.class).jws()));
    }

    @PostMapping(path = "/detached/sign", consumes = APPLICATION_JSON_VALUE)
    public WrappedSigner.Detached signDetached(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        return detached.signDetached(payload(read(request, Payload.class).payload()));
    }

    @PostMapping(path = "/detached/verify", consumes = APPLICATION_JSON_VALUE)
    public Verification verifyDetached(HttpServletRequest request, HttpServletResponse response) {
        authorize(request, response);
        var input = read(request, DetachedRequest.class);
        return new Verification(detached.verifyDetached(payload(input.payload()), input.signature()));
    }

    @PreDestroy
    void destroy() {
        jws.close();
        detached.close();
    }

    private void authorize(HttpServletRequest request, HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        String header = request.getHeader("Authorization");
        if (header == null || !MessageDigest.isEqual(credential, header.getBytes(UTF_8))) {
            response.setHeader("WWW-Authenticate", "Bearer");
            throw new ResponseStatusException(UNAUTHORIZED);
        }
    }

    private static byte[] payload(String value) {
        try {
            return WrappedSigner.decode(value, 0, WrappedSigner.MAX_PAYLOAD);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(BAD_REQUEST, "Invalid signing payload");
        }
    }

    private static <T> T read(HttpServletRequest request, Class<T> type) {
        try {
            byte[] body = request.getInputStream().readNBytes(MAX_REQUEST + 1);
            if (body.length > MAX_REQUEST) throw new ResponseStatusException(CONTENT_TOO_LARGE);
            T parsed = JSON.readValue(body, type);
            if (parsed != null) return parsed;
        } catch (IOException | JacksonException e) {
            throw new ResponseStatusException(BAD_REQUEST, "Invalid signing request");
        }
        throw new ResponseStatusException(BAD_REQUEST, "Invalid signing request");
    }

    public record Payload(String payload) {}
    public record Jws(String jws) {}
    public record DetachedRequest(String payload, WrappedSigner.Detached signature) {}
    public record Verification(boolean valid) {}
    public record Jwks(List<WrappedSigner.Jwk> keys) {}
}
