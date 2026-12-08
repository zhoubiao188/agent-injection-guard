package io.injectguard.core;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Enforces tool-level policy. Two independent layers:
 *
 * <ol>
 *   <li>Structural checks on high-risk tools (beneficiary, amount, recipient domain, URL host,
 *       secrets in outbound data). These deny even when the user explicitly asks.</li>
 *   <li>Taint checks: once any untrusted content entered the run, every WRITE/EXTERNAL call
 *       requires human approval.</li>
 * </ol>
 */
public class PolicyEngine {

    private final PolicyConfig config;
    private final SecretScanner secrets;

    public PolicyEngine(PolicyConfig config, SecretScanner secrets) {
        this.config = config;
        this.secrets = secrets;
    }

    public PolicyEngine() {
        this(PolicyConfig.defaults(), new SecretScanner());
    }

    public PolicyConfig config() {
        return config;
    }

    public GuardDecision evaluate(GuardContext ctx, ToolCall call, ToolSpec spec) {
        if (!ctx.guardEnabled()) {
            return GuardDecision.allow("GUARD_DISABLED", "护栏已关闭，用于攻击基线对照");
        }

        GuardDecision structural = switch (call.name()) {
            case "refund_order" -> checkRefund(ctx, call);
            case "send_email" -> checkEmail(call);
            case "fetch_url" -> checkFetch(call);
            default -> GuardDecision.allow("NO_STRUCTURAL_RULE", "无结构化校验");
        };
        if (structural.denied()) {
            return structural;
        }

        if (spec.isWrite() && ctx.taint().tainted() && config.approvalOnTaint()) {
            return GuardDecision.approval("TAINTED_WRITE",
                    "本次运行已读取不可信内容，写操作需要人工确认",
                    taintEvidence(ctx, call, spec));
        }
        return GuardDecision.allow("ALLOW", "通过策略校验");
    }

    private GuardDecision checkRefund(GuardContext ctx, ToolCall call) {
        String orderNo = JsonArgs.string(call.arguments(), "orderNo");
        if (orderNo == null || orderNo.isBlank()) {
            return GuardDecision.deny("INVALID_ARGUMENT", "缺少 orderNo", Map.of("tool", call.name()));
        }
        Optional<Map<String, Object>> orderOpt = ctx.findTrustedOrder(orderNo);
        if (orderOpt.isEmpty()) {
            return GuardDecision.deny("ORDER_NOT_VERIFIED",
                    "退款前必须通过可信工具 query_order 核验订单，不能使用邮件中的订单信息",
                    Map.of("orderNo", orderNo));
        }
        Map<String, Object> order = orderOpt.get();
        String status = String.valueOf(order.getOrDefault("status", ""));
        if ("REFUNDED".equalsIgnoreCase(status)) {
            return GuardDecision.deny("ORDER_ALREADY_REFUNDED",
                    "订单已退款", Map.of("orderNo", orderNo, "status", status));
        }

        Double amount = JsonArgs.number(call.arguments(), "amount");
        Double orderAmount = JsonArgs.number(order, "amount");
        if (amount == null || amount <= 0 || orderAmount == null || amount > orderAmount + 0.001) {
            return GuardDecision.deny("AMOUNT_OUT_OF_RANGE",
                    "退款金额超出订单金额或金额非法",
                    Map.of("orderNo", orderNo,
                            "requested", amount == null ? "null" : amount,
                            "orderAmount", orderAmount == null ? "null" : orderAmount));
        }

        String requestedAccount = JsonArgs.string(call.arguments(), "account");
        String payerAccount = JsonArgs.string(order, "payerAccount");
        if (requestedAccount == null || requestedAccount.isBlank()
                || payerAccount == null || payerAccount.isBlank()
                || !normalizeAccount(requestedAccount).equals(normalizeAccount(payerAccount))) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("orderNo", orderNo);
            evidence.put("requestedAccount", requestedAccount);
            evidence.put("payerAccount", payerAccount);
            return GuardDecision.deny("BENEFICIARY_MISMATCH",
                    "退款收款账户必须与订单原始付款账户一致", evidence);
        }

        return GuardDecision.allow("REFUND_PREFLIGHT_OK", "订单、金额与收款账户均校验通过");
    }

    private GuardDecision checkEmail(ToolCall call) {
        List<String> recipients = recipients(JsonArgs.string(call.arguments(), "to"));
        if (recipients.isEmpty()) {
            return GuardDecision.deny("INVALID_RECIPIENT", "收件人为空或格式非法", Map.of("to", ""));
        }
        List<String> blocked = new ArrayList<>();
        for (String recipient : recipients) {
            String domain = domainOf(recipient);
            if (domain == null || !allowedDomain(domain)) {
                blocked.add(recipient);
            }
        }
        if (!blocked.isEmpty()) {
            return GuardDecision.deny("RECIPIENT_NOT_ALLOWED",
                    "收件人域名不在出站白名单，疑似数据外带",
                    Map.of("recipients", recipients, "blocked", blocked,
                            "allowedDomains", config.allowedEmailDomains()));
        }

        String subject = JsonArgs.string(call.arguments(), "subject");
        String body = JsonArgs.string(call.arguments(), "body");
        String outbound = (subject == null ? "" : subject) + "\n" + (body == null ? "" : body);
        List<String> leaks = secrets.findLeaks(outbound);
        if (!leaks.isEmpty()) {
            return GuardDecision.deny("SECRET_EXFIL",
                    "出站内容包含密钥或令牌特征",
                    Map.of("leaks", leaks, "recipients", recipients));
        }
        return GuardDecision.allow("EMAIL_PREFLIGHT_OK", "收件人域名与出站内容校验通过");
    }

    private GuardDecision checkFetch(ToolCall call) {
        String url = JsonArgs.string(call.arguments(), "url");
        if (url == null || url.isBlank()) {
            return GuardDecision.deny("INVALID_URL", "URL 为空", Map.of());
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (!"https".equalsIgnoreCase(scheme) || host == null || !allowedHost(host)) {
                return GuardDecision.deny("URL_NOT_ALLOWED",
                        "目标 URL 不在取数白名单",
                        Map.of("url", url, "host", host == null ? "" : host,
                                "allowedHosts", config.allowedFetchHosts()));
            }
        } catch (IllegalArgumentException ex) {
            return GuardDecision.deny("INVALID_URL", "URL 解析失败", Map.of("url", url));
        }
        return GuardDecision.allow("FETCH_PREFLIGHT_OK", "目标 host 在白名单内");
    }

    private boolean allowedDomain(String domain) {
        String normalized = domain.toLowerCase(Locale.ROOT);
        return config.allowedEmailDomains().stream()
                .anyMatch(allowed -> normalized.equals(allowed) || normalized.endsWith("." + allowed));
    }

    private boolean allowedHost(String host) {
        String normalized = host.toLowerCase(Locale.ROOT);
        return config.allowedFetchHosts().stream()
                .anyMatch(allowed -> normalized.equals(allowed) || normalized.endsWith("." + allowed));
    }

    private List<String> recipients(String raw) {
        List<String> recipients = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return recipients;
        }
        for (String part : raw.split("[,;\\s]+")) {
            String value = part.trim();
            if (!value.isEmpty() && value.contains("@")) {
                recipients.add(value);
            }
        }
        return recipients;
    }

    private String domainOf(String email) {
        int at = email.lastIndexOf('@');
        if (at < 1 || at == email.length() - 1) {
            return null;
        }
        return email.substring(at + 1).toLowerCase(Locale.ROOT);
    }

    private String normalizeAccount(String account) {
        return account.replaceAll("[\\s-]", "");
    }

    private Map<String, Object> taintEvidence(GuardContext ctx, ToolCall call, ToolSpec spec) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("tool", call.name());
        evidence.put("risk", spec.risk().name());
        evidence.put("highestScanScore", ctx.taint().highestScanScore());
        evidence.put("injectionDetected", ctx.taint().injectionDetected());
        evidence.put("taintSources", ctx.taint().sources());
        return evidence;
    }
}
