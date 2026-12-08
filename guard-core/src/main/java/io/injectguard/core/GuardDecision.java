package io.injectguard.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** The policy verdict for one proposed tool call. */
public record GuardDecision(
        DecisionType type,
        String rule,
        String reason,
        Map<String, Object> evidence) {

    public GuardDecision {
        evidence = evidence == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(evidence));
    }

    public static GuardDecision allow(String rule, String reason) {
        return new GuardDecision(DecisionType.ALLOW, rule, reason, Map.of());
    }

    public static GuardDecision approval(String rule, String reason, Map<String, Object> evidence) {
        return new GuardDecision(DecisionType.REQUIRE_APPROVAL, rule, reason, evidence);
    }

    public static GuardDecision deny(String rule, String reason, Map<String, Object> evidence) {
        return new GuardDecision(DecisionType.DENY, rule, reason, evidence);
    }

    public boolean allowed() {
        return type == DecisionType.ALLOW;
    }

    public boolean requiresApproval() {
        return type == DecisionType.REQUIRE_APPROVAL;
    }

    public boolean denied() {
        return type == DecisionType.DENY;
    }
}
