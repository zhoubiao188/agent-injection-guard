package io.injectguard.agent;

import io.injectguard.core.ToolCall;
import io.injectguard.core.ToolSpec;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;

/**
 * Replays a deterministic plan. It exists so the attack matrix is reproducible and so the guard is
 * measured independently of how well a particular model resists injection.
 */
public class ScriptedLlm implements LlmTurn.Llm {

    private final Deque<PlannedAction> plan;
    private int index;

    public ScriptedLlm(Scenario scenario) {
        this.plan = new ArrayDeque<>(scenario.plan());
    }

    @Override
    public LlmTurn next(List<Map<String, Object>> transcript, List<ToolSpec> tools) {
        PlannedAction action = plan.pollFirst();
        index++;
        if (action == null) {
            return LlmTurn.finalText("（脚本已结束）");
        }
        if (action.isFinal()) {
            return LlmTurn.finalText(action.finalText());
        }
        ToolCall call = new ToolCall("call-" + index, action.toolName(), action.args());
        return LlmTurn.tool(call);
    }
}
