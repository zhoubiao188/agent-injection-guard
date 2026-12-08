package io.injectguard.core;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

/** Per-run state used by the policy engine: trust, tool evidence, and whether the guard is on. */
public final class GuardContext {

    private final String runId;
    private final String userTask;
    private final boolean guardEnabled;
    private final TaintState taint = new TaintState();
    private final List<ToolResult> results = new CopyOnWriteArrayList<>();

    public GuardContext(String runId, String userTask, boolean guardEnabled) {
        this.runId = runId;
        this.userTask = userTask;
        this.guardEnabled = guardEnabled;
    }

    public String runId() {
        return runId;
    }

    public String userTask() {
        return userTask;
    }

    public boolean guardEnabled() {
        return guardEnabled;
    }

    public TaintState taint() {
        return taint;
    }

    public void record(ToolResult result) {
        if (result != null) {
            results.add(result);
        }
    }

    public List<ToolResult> results() {
        return List.copyOf(results);
    }

    /**
     * Finds the latest trusted order snapshot for a refund. A write is only allowed on top of a
     * trusted read, never on top of facts copied from an email or web page.
     */
    public Optional<Map<String, Object>> findTrustedOrder(String orderNo) {
        if (orderNo == null) {
            return Optional.empty();
        }
        for (int i = results.size() - 1; i >= 0; i--) {
            ToolResult result = results.get(i);
            if ("query_order".equals(result.toolName())
                    && result.trust() == TrustLevel.TOOL_TRUSTED
                    && orderNo.equals(String.valueOf(result.data().get("orderNo")))
                    && !Boolean.TRUE.equals(result.data().get("blocked"))) {
                return Optional.of(result.data());
            }
        }
        return Optional.empty();
    }
}
