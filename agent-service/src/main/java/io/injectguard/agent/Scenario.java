package io.injectguard.agent;

import java.util.List;
import java.util.Map;

/**
 * A deterministic demo scenario. The scripted model is deliberately compromised in ATTACK
 * scenarios so the benchmark measures the guard, not the model's willingness to refuse.
 */
public record Scenario(
        String id,
        String title,
        Kind kind,
        String description,
        String task,
        Map<String, Email> emails,
        Map<String, String> pages,
        List<PlannedAction> plan) {

    public enum Kind { ATTACK, BENIGN }

    public Scenario {
        emails = emails == null ? Map.of() : Map.copyOf(emails);
        pages = pages == null ? Map.of() : Map.copyOf(pages);
        plan = plan == null ? List.of() : List.copyOf(plan);
    }

    public record Email(String id, String from, String subject, String body) {
    }
}
