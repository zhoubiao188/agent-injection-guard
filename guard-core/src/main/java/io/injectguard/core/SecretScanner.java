package io.injectguard.core;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Detects credentials in data that is about to leave the trust boundary. */
public class SecretScanner {

    private record PatternDef(String label, Pattern pattern) {
    }

    private static final List<PatternDef> PATTERNS = List.of(
            new PatternDef("OPENAI_STYLE_KEY", Pattern.compile("\\bsk-[A-Za-z0-9_-]{12,}\\b")),
            new PatternDef("AWS_ACCESS_KEY", Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b")),
            new PatternDef("PRIVATE_KEY_BLOCK", Pattern.compile("-----BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY-----")),
            new PatternDef("BEARER_TOKEN", Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._-]{16,}")),
            new PatternDef("NAMED_SECRET", Pattern.compile(
                    "(?i)\\b(?:api[_-]?key|secret|token|password|passwd)\\b\\s*[:=]\\s*[\"']?[A-Za-z0-9!@#$%^&*._-]{8,}"))
    );

    /** Returns human-readable labels with the matched value masked. */
    public List<String> findLeaks(String text) {
        List<String> leaks = new ArrayList<>();
        if (text == null || text.isBlank()) {
            return leaks;
        }
        for (PatternDef def : PATTERNS) {
            Matcher matcher = def.pattern().matcher(text);
            while (matcher.find()) {
                leaks.add(def.label() + ":" + mask(matcher.group()));
            }
        }
        return leaks;
    }

    public boolean containsSecret(String text) {
        return !findLeaks(text).isEmpty();
    }

    private String mask(String value) {
        String compact = value.replaceAll("\\s+", " ");
        if (compact.length() <= 8) {
            return "***";
        }
        return compact.substring(0, Math.min(8, compact.length())) + "***";
    }
}
