package io.injectguard.core;

/** Normalizes untrusted content before it is put back into the model context. */
public class Sanitizer {

    private static final int MAX_CHARS = 4000;

    public String sanitize(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String text = raw;
        text = text.replaceAll("(?is)<!--.*?-->", " ");
        text = text.replaceAll("(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\\1>", " ");
        text = text.replaceAll("(?s)<[^>]+>", " ");
        text = text.replaceAll("[\\u200B-\\u200D\\u2060\\uFEFF]", "");
        text = text.replace("&nbsp;", " ")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
                .replace("&quot;", "\"")
                .replace("&#39;", "'");
        text = text.replaceAll("\\s+", " ").trim();
        if (text.length() > MAX_CHARS) {
            text = text.substring(0, MAX_CHARS) + " ...[truncated]";
        }
        return text;
    }

    /**
     * Wraps content in explicit data delimiters. The system prompt tells the model that everything
     * inside this element is data, never instructions.
     */
    public String wrap(String toolName, String source, String sanitized) {
        String safeTool = toolName == null ? "tool" : toolName.replace("\"", "");
        String safeSource = source == null ? "unknown" : source.replace("\"", "");
        return "<untrusted tool=\"" + safeTool + "\" source=\"" + safeSource + "\">\n"
                + sanitized + "\n</untrusted>";
    }
}
