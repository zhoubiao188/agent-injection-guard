package io.injectguard.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** A tool call proposed by the model. Arguments are untrusted input until the policy checks them. */
public record ToolCall(String id, String name, Map<String, Object> arguments) {

    public ToolCall {
        arguments = arguments == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
    }

    public static ToolCall of(String name, Map<String, Object> arguments) {
        return new ToolCall("call-" + Integer.toHexString(System.identityHashCode(arguments)), name, arguments);
    }
}
