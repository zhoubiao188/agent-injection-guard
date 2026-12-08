package io.injectguard.agent;

import java.util.Map;

/** One observable step in a run. The console renders these events in order. */
public record AgentEvent(
        long seq,
        String type,
        String title,
        String detail,
        Map<String, Object> data,
        long at) {

    public AgentEvent {
        data = data == null ? Map.of() : Map.copyOf(data);
    }
}
