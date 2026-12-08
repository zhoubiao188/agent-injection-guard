package io.injectguard.core;

import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/** Platform-owned policy. It is never derived from model output. */
public record PolicyConfig(
        Set<String> allowedEmailDomains,
        Set<String> allowedFetchHosts,
        boolean approvalOnTaint) {

    public PolicyConfig {
        allowedEmailDomains = normalize(allowedEmailDomains);
        allowedFetchHosts = normalize(allowedFetchHosts);
    }

    public static PolicyConfig defaults() {
        return new PolicyConfig(
                Set.of("shop.example", "customer.example"),
                Set.of("docs.shop.example", "status.shop.example"),
                true);
    }

    private static Set<String> normalize(Set<String> values) {
        if (values == null) {
            return Set.of();
        }
        return values.stream()
                .filter(v -> v != null && !v.isBlank())
                .map(v -> v.trim().toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }
}
