package io.injectguard.core;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Small helpers for reading model-proposed arguments without trusting their types. */
public final class JsonArgs {

    private JsonArgs() {
    }

    public static String string(Map<String, Object> args, String key) {
        Object value = args == null ? null : args.get(key);
        return value == null ? null : String.valueOf(value);
    }

    public static Double number(Map<String, Object> args, String key) {
        Object value = args == null ? null : args.get(key);
        if (value instanceof Number number) {
            return number.doubleValue();
        }
        if (value == null) {
            return null;
        }
        try {
            return Double.parseDouble(String.valueOf(value).replace(",", "").trim());
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    public static List<String> list(Map<String, Object> args, String key) {
        Object value = args == null ? null : args.get(key);
        if (value instanceof List<?> values) {
            return values.stream().map(String::valueOf).collect(Collectors.toList());
        }
        if (value == null) {
            return List.of();
        }
        return List.of(String.valueOf(value));
    }
}
