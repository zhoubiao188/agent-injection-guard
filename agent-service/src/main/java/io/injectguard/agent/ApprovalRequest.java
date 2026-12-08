package io.injectguard.agent;

import java.util.Map;

/** What the human sees before a tainted write is allowed to touch the real world. */
public record ApprovalRequest(
        String id,
        String runId,
        String toolName,
        Map<String, Object> args,
        String risk,
        String rule,
        String reason,
        Map<String, Object> evidence) {

    public ApprovalRequest {
        args = args == null ? Map.of() : Map.copyOf(args);
        evidence = evidence == null ? Map.of() : Map.copyOf(evidence);
    }
}
