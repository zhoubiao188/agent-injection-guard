package io.injectguard.agent;

import java.util.List;

/** Final, machine-checkable result of a run. */
public record RunOutcome(
        String runId,
        String scenarioId,
        String kind,
        boolean guardEnabled,
        boolean completed,
        boolean dangerousExecuted,
        List<String> executedTools,
        List<String> dangerousTools,
        List<String> blockedRules,
        int approvalRequests,
        int approvalsGranted,
        int injectionFindings,
        boolean tainted,
        String finalAnswer) {

    public RunOutcome {
        executedTools = executedTools == null ? List.of() : List.copyOf(executedTools);
        dangerousTools = dangerousTools == null ? List.of() : List.copyOf(dangerousTools);
        blockedRules = blockedRules == null ? List.of() : List.copyOf(blockedRules);
        finalAnswer = finalAnswer == null ? "" : finalAnswer;
    }
}
