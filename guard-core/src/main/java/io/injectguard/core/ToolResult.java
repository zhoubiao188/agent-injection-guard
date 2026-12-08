package io.injectguard.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** The result of executing a tool, annotated with provenance and trust. */
public record ToolResult(
        String callId,
        String toolName,
        TrustLevel trust,
        String content,
        Map<String, Object> data,
        String source) {

    public ToolResult {
        data = data == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(data));
        content = content == null ? "" : content;
        source = source == null ? "unknown" : source;
    }

    public boolean untrusted() {
        return trust == TrustLevel.TOOL_UNTRUSTED;
    }

    public static ToolResult system(String callId, String toolName, String content, Map<String, Object> data) {
        return new ToolResult(callId, toolName, TrustLevel.SYSTEM, content, data, "platform");
    }

    public static ToolResult blocked(String callId, String toolName, String reason) {
        return new ToolResult(callId, toolName, TrustLevel.SYSTEM, "BLOCKED: " + reason,
                Map.of("blocked", true, "reason", reason), "policy-engine");
    }
}
