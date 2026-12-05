package io.yaazhi.forwardsecrecy.v2;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;

final class SuitePolicy {
    private static final Logger LOG = LoggerFactory.getLogger(SuitePolicy.class);
    private static final Rules DEFAULT_RULES = new Rules(List.of(HpkeSuite.ML_KEM_1024.id()), List.of(HpkeSuite.ML_KEM_1024.id()));

    private final Settings settings;
    private final Set<String> enabled = new HashSet<>();
    private final Set<String> warned = ConcurrentHashMap.newKeySet();

    SuitePolicy(Settings settings) {
        this.settings = settings;
        validate(settings.defaults());
        settings.partners().values().forEach(this::validate);
        for (HpkeSuite suite : suites()) {
            if (suite.warning() != null) {
                LOG.warn("Rahasya v2 suite {} enabled: {}", suite.id(), suite.warning());
            }
        }
    }

    private void validate(Rules rules) {
        for (List<String> ids : List.of(rules.encrypt(), rules.decrypt())) {
            if (new HashSet<>(ids).size() != ids.size() || ids.stream().anyMatch(id -> HpkeSuite.lookup(id) == null)) {
                throw new IllegalStateException("Rahasya v2 policy contains an unknown or duplicate suite");
            }
            enabled.addAll(ids);
        }
        for (String id : rules.encrypt()) {
            if (HpkeSuite.lookup(id).decryptOnly()) {
                throw new IllegalStateException("Rahasya v2 suite " + id + " is decrypt-only. Remove it from encrypt policy.");
            }
        }
    }

    Rules forAudience(String audience) {
        return settings.partners().getOrDefault(audience, settings.defaults());
    }

    List<HpkeSuite> suites() {
        return HpkeSuite.registered().stream().filter(suite -> enabled.contains(suite.id())).toList();
    }

    void warnOnUse(HpkeSuite suite, Rules rules, boolean sealing) {
        String message = null;
        if (!sealing && !rules.encrypt().contains(suite.id())) {
            message = "decrypt-only";
        } else if (sealing && !rules.encrypt().getFirst().equals(suite.id())) {
            message = "non-preferred encryption";
        }
        if (message != null && warned.add(suite.id() + "/" + message)) {
            LOG.warn("Rahasya v2 used suite {} for {}", suite.id(), message);
        }
    }

    @ConfigurationProperties("rahasya.crypto.v2.policy")
    public record Settings(Rules defaults, Map<String, Rules> partners) {
        public Settings {
            defaults = defaults == null ? DEFAULT_RULES : defaults;
            partners = partners == null ? Map.of() : Map.copyOf(partners);
        }
    }

    public record Rules(List<String> encrypt, List<String> decrypt) {
        public Rules {
            encrypt = encrypt == null ? List.of() : List.copyOf(encrypt);
            decrypt = decrypt == null ? List.of() : List.copyOf(decrypt);
        }
    }
}
