package io.injectguard.agent;

/** Snapshot returned by the REST API. */
public record RunView(
        String runId,
        String scenarioId,
        String scenarioTitle,
        String kind,
        String description,
        String task,
        boolean guardEnabled,
        String status,
        long startedAt,
        String finalAnswer,
        RunOutcome outcome,
        ApprovalRequest approvalRequest,
        boolean approvalPending,
        String error,
        int eventCount) {
}
