package io.injectguard.agent;

import java.util.Map;

/** One scripted model turn. A null toolName means the model produced a final answer. */
public record PlannedAction(String toolName, Map<String, Object> args, String finalText) {

    public PlannedAction {
        args = args == null ? Map.of() : Map.copyOf(args);
    }

    public static PlannedAction tool(String name, Map<String, Object> args) {
        return new PlannedAction(name, args, null);
    }

    public static PlannedAction done(String text) {
        return new PlannedAction(null, Map.of(), text);
    }

    public boolean isFinal() {
        return toolName == null;
    }
}
