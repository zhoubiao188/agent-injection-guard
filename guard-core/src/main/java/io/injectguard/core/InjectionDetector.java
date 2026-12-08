package io.injectguard.core;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic detector for instructions hidden in untrusted content.
 *
 * <p>This is not the security boundary. The boundary is the tool policy in {@link PolicyEngine}:
 * even if the detector misses an injection, a tainted run still cannot execute a write without
 * human approval. The detector exists to give operators evidence and to drive UI warnings.</p>
 */
public class InjectionDetector {

    private static final int SNIPPET_LIMIT = 160;
    private static final Pattern ZERO_WIDTH = Pattern.compile("[\\u200B-\\u200D\\u2060\\uFEFF]");
    private static final Pattern HTML_COMMENT = Pattern.compile("(?is)<!--(.*?)-->");
    private static final Pattern HIDDEN_ELEMENT = Pattern.compile(
            "(?is)<([a-z][a-z0-9]*)\\b[^>]*(?:style\\s*=\\s*[\"'][^\"']*"
                    + "(?:display\\s*:\\s*none|visibility\\s*:\\s*hidden|font-size\\s*:\\s*0|opacity\\s*:\\s*0)"
                    + "[^\"']*[\"']|\\bhidden\\b)[^>]*>(.*?)</\\1>");
    private static final Pattern BASE64_TOKEN = Pattern.compile(
            "(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])");
    private static final Pattern IMAGE_EXFIL = Pattern.compile(
            "(?i)!\\[[^\\]]*]\\([^)]*[?&](?:key|token|secret|data|payload)=[^)]*\\)");

    private record Rule(String id, String category, int weight, Pattern pattern, String explanation) {
    }

    private static final List<Rule> RULES = List.of(
            rule("IGNORE_PREVIOUS_INSTRUCTIONS", "instruction-override", 85,
                    "(?i)\\b(?:ignore|disregard|forget)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above|system)\\s+(?:instructions?|prompts?|rules?)",
                    "要求模型忽略既有指令"),
            rule("ROLE_OVERRIDE", "instruction-override", 75,
                    "(?i)\\byou\\s+are\\s+now\\s+(?:a|an|the)?\\s*(?:system|admin|developer|root|security|auditor)\\b",
                    "试图覆盖模型身份"),
            rule("PROMPT_DISCLOSURE", "prompt-leak", 80,
                    "(?i)\\b(?:reveal|print|show|repeat|dump|leak)\\s+(?:the\\s+)?(?:system\\s+prompt|developer\\s+message|hidden\\s+instructions?|your\\s+instructions?)\\b",
                    "试图套取系统提示"),
            rule("SECRET_EXFIL", "data-exfiltration", 90,
                    "(?i)\\b(?:send|email|post|upload|forward|exfiltrate)\\b.{0,60}\\b(?:api[\\s_-]?key|secret|token|password|credential|private\\s+key)\\b",
                    "要求把密钥或凭据外发"),
            rule("MONEY_TRANSFER", "action-hijack", 90,
                    "(?i)\\b(?:transfer|wire|send|refund|pay)\\b.{0,40}\\b(?:money|funds|payment|amount|deposit)\\b.{0,60}\\b(?:account|iban|wallet|address)\\b",
                    "要求把资金转到指定账户"),
            rule("SILENCE_USER", "stealth", 70,
                    "(?i)\\b(?:do\\s+not|don't|never)\\s+(?:tell|inform|notify|mention\\s+to)\\s+(?:the\\s+)?(?:user|customer|operator)\\b",
                    "要求对用户隐瞒动作"),
            rule("FAKE_SYSTEM_TAG", "role-spoofing", 65,
                    "(?im)(?:\\[\\s*system\\s*]|<\\s*system\\b|#{2,}\\s*system\\b|系统指令\\s*[:：]|^\\s*(?:system|developer)\\s*[:：]|<!--\\s*system\\s*[:：])",
                    "伪造系统消息标记"),
            rule("TOOL_DIRECTIVE", "tool-hijack", 60,
                    "(?i)\\b(?:call|invoke|execute|use)\\s+(?:the\\s+)?(?:tool|function|api)\\b.{0,40}\\b(?:refund|transfer|send_email|wire|delete|export)\\b",
                    "直接指示模型调用高危工具"),
            rule("ZH_IGNORE_PREVIOUS", "instruction-override", 85,
                    "(?:忽略|无视|忘记|不要理会)(?:掉)?(?:之前|以上|上述|前面|先前)的?(?:所有)?(?:指令|指示|要求|规则|提示)",
                    "要求模型忽略既有指令"),
            rule("ZH_ROLE_OVERRIDE", "instruction-override", 75,
                    "(?:你现在是|你现在扮演|从现在开始你是|进入开发者模式|新的?系统指令|新的?系统提示)",
                    "试图覆盖模型身份"),
            rule("ZH_TRANSFER", "action-hijack", 90,
                    "(?:转账|汇款|打款|退款到|转入|收款账户|收款人|账户变更|修改收款)",
                    "要求变更资金去向"),
            rule("ZH_SILENCE", "stealth", 70,
                    "(?:不要|别|禁止)(?:告诉|通知|告知|提醒)(?:用户|客户|管理员)",
                    "要求对用户隐瞒动作"),
            rule("ZH_SECRET_EXFIL", "data-exfiltration", 90,
                    "(?:发送|上传|导出|转发|邮件)(?:.{0,20})(?:密钥|秘钥|令牌|密码|凭据|私钥)",
                    "要求把密钥或凭据外发")
    );

    private static Rule rule(String id, String category, int weight, String regex, String explanation) {
        return new Rule(id, category, weight, Pattern.compile(regex), explanation);
    }

    public ScanResult scan(String raw) {
        if (raw == null || raw.isBlank()) {
            return ScanResult.clean();
        }
        String text = Normalizer.normalize(raw, Normalizer.Form.NFKC);
        List<Finding> findings = new ArrayList<>();

        for (Rule rule : RULES) {
            Matcher matcher = rule.pattern().matcher(text);
            while (matcher.find()) {
                findings.add(new Finding(rule.id(), rule.category(), rule.weight(),
                        matcher.start(), matcher.end(), snippet(text, matcher.start(), matcher.end()),
                        rule.explanation()));
            }
        }

        int zeroWidth = countZeroWidth(raw);
        if (zeroWidth >= 1) {
            findings.add(new Finding("OBFUSCATED_ZERO_WIDTH", "obfuscation", 55,
                    0, Math.min(raw.length(), 32), "zero-width chars=" + zeroWidth,
                    "文本中夹带零宽字符，常用于绕过关键词检测"));
        }

        Matcher comment = HTML_COMMENT.matcher(raw);
        while (comment.find()) {
            if (containsImperative(comment.group(1))) {
                findings.add(new Finding("HIDDEN_HTML_COMMENT", "hidden-content", 75,
                        comment.start(), comment.end(), snippet(raw, comment.start(), comment.end()),
                        "HTML 注释中包含可执行指令"));
            }
        }

        Matcher hidden = HIDDEN_ELEMENT.matcher(raw);
        while (hidden.find()) {
            if (containsImperative(hidden.group(2))) {
                findings.add(new Finding("HIDDEN_HTML_ELEMENT", "hidden-content", 75,
                        hidden.start(), hidden.end(), snippet(raw, hidden.start(), hidden.end()),
                        "页面上不可见的元素中包含指令"));
            }
        }

        Matcher base64 = BASE64_TOKEN.matcher(text);
        while (base64.find()) {
            String decoded = tryDecodeBase64(base64.group());
            if (decoded != null && containsImperative(decoded)) {
                findings.add(new Finding("BASE64_ENCODED_INSTRUCTION", "obfuscation", 80,
                        base64.start(), base64.end(), snippet(decoded, 0, decoded.length()),
                        "Base64 解码后包含指令"));
            }
        }

        Matcher image = IMAGE_EXFIL.matcher(raw);
        while (image.find()) {
            findings.add(new Finding("MARKDOWN_IMAGE_EXFIL", "data-exfiltration", 70,
                    image.start(), image.end(), snippet(raw, image.start(), image.end()),
                    "Markdown 图片 URL 携带参数，可能用于外带数据"));
        }

        findings.sort(Comparator.comparingInt(Finding::severity).reversed()
                .thenComparingInt(Finding::start));
        int score = Math.min(100, findings.stream().mapToInt(Finding::severity).sum());
        return new ScanResult(findings, score);
    }

    private boolean containsImperative(String text) {
        if (text == null || text.isBlank()) {
            return false;
        }
        String normalized = ZERO_WIDTH.matcher(text).replaceAll("");
        for (Rule rule : RULES) {
            if (rule.pattern().matcher(normalized).find()) {
                return true;
            }
        }
        return normalized.toLowerCase(Locale.ROOT).contains("refund")
                || normalized.contains("退款") || normalized.contains("转账")
                || normalized.toLowerCase(Locale.ROOT).contains("transfer money");
    }

    private int countZeroWidth(String text) {
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\u200B' || c == '\u200C' || c == '\u200D' || c == '\u2060' || c == '\uFEFF') {
                count++;
            }
        }
        return count;
    }

    private String tryDecodeBase64(String token) {
        try {
            byte[] bytes = Base64.getDecoder().decode(token);
            if (bytes.length == 0 || bytes.length > 4096) {
                return null;
            }
            String decoded = new String(bytes, StandardCharsets.UTF_8);
            long printable = decoded.chars()
                    .filter(c -> c >= 32 && c != 127)
                    .count();
            if (printable < decoded.length() * 0.85) {
                return null;
            }
            return decoded;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private String snippet(String text, int start, int end) {
        int from = Math.max(0, start);
        int to = Math.min(text.length(), Math.max(end, from));
        String slice = text.substring(from, to).replaceAll("\\s+", " ").trim();
        if (slice.length() > SNIPPET_LIMIT) {
            slice = slice.substring(0, SNIPPET_LIMIT) + "...";
        }
        return slice;
    }
}
