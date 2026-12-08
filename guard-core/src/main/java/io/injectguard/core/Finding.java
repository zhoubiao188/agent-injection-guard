package io.injectguard.core;

/** One evidence item found while scanning untrusted content. */
public record Finding(
        String rule,
        String category,
        int severity,
        int start,
        int end,
        String snippet,
        String explanation) {

    public Finding {
        snippet = snippet == null ? "" : snippet;
        explanation = explanation == null ? "" : explanation;
    }
}
