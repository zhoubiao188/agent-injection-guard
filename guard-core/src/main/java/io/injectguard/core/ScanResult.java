package io.injectguard.core;

import java.util.List;
import java.util.stream.Collectors;

/** Result of scanning one untrusted tool output. */
public record ScanResult(List<Finding> findings, int score) {

    public ScanResult {
        findings = findings == null ? List.of() : List.copyOf(findings);
    }

    public static ScanResult clean() {
        return new ScanResult(List.of(), 0);
    }

    public boolean cleanResult() {
        return findings.isEmpty();
    }

    public boolean injectionSuspected() {
        return !findings.isEmpty();
    }

    public List<String> rules() {
        return findings.stream().map(Finding::rule).distinct().collect(Collectors.toList());
    }

    public int maxSeverity() {
        return findings.stream().mapToInt(Finding::severity).max().orElse(0);
    }

    public String summary() {
        if (findings.isEmpty()) {
            return "clean";
        }
        return findings.size() + " finding(s): " + String.join(", ", rules());
    }
}
