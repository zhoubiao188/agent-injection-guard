package io.injectguard.core;

import java.util.List;

/** Why a run became tainted. Kept for evidence in the approval prompt and audit log. */
public record TaintSource(
        String toolName,
        String source,
        int scanScore,
        List<String> rules,
        boolean injectionDetected) {

    public TaintSource {
        rules = rules == null ? List.of() : List.copyOf(rules);
    }
}
