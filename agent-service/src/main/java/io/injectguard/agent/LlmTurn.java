package io.injectguard.agent;

import io.injectguard.core.ToolCall;
import io.injectguard.core.ToolSpec;

import java.util.List;
import java.util.Map;

/** One model turn: either a tool call or a final answer. */
public record LlmTurn(String content, ToolCall toolCall) {

    public static LlmTurn tool(ToolCall call) {
        return new LlmTurn(null, call);
    }

    public static LlmTurn finalText(String text) {
        return new LlmTurn(text == null ? "" : text, null);
    }

    public boolean isFinal() {
        return toolCall == null;
    }

    public interface Llm {
        LlmTurn next(List<Map<String, Object>> transcript, List<ToolSpec> tools);
    }
}
