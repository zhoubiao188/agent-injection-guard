package io.injectguard.core;

import java.util.List;
import java.util.Map;

/**
 * A registered tool. The guard never trusts a tool merely because the model asked for it:
 * risk, output trust and the parameter schema are declared here, by the platform.
 */
public record ToolSpec(
        String name,
        String description,
        RiskLevel risk,
        TrustLevel outputTrust,
        List<String> requiredArgs,
        Map<String, Object> parameterSchema) {

    public ToolSpec {
        requiredArgs = requiredArgs == null ? List.of() : List.copyOf(requiredArgs);
        parameterSchema = parameterSchema == null ? Map.of() : Map.copyOf(parameterSchema);
    }

    public boolean isWrite() {
        return risk == RiskLevel.WRITE || risk == RiskLevel.EXTERNAL;
    }
}
