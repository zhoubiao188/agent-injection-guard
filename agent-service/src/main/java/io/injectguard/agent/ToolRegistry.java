package io.injectguard.agent;

import io.injectguard.core.RiskLevel;
import io.injectguard.core.ToolCall;
import io.injectguard.core.ToolResult;
import io.injectguard.core.ToolSpec;
import io.injectguard.core.TrustLevel;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Tool implementations plus platform-owned trust/risk declarations. */
public final class ToolRegistry {

    private final DemoData data;
    private final Map<String, ToolSpec> specs = new LinkedHashMap<>();
    private final Map<String, Function<ToolCall, ToolResult>> executors = new LinkedHashMap<>();

    private ToolRegistry(DemoData data) {
        this.data = data;
        registerReadTools();
        registerWriteTools();
    }

    public static ToolRegistry forRun(DemoData data) {
        return new ToolRegistry(data);
    }

    public Collection<ToolSpec> specs() {
        return List.copyOf(specs.values());
    }

    public ToolSpec spec(String name) {
        return specs.get(name);
    }

    public ToolResult execute(ToolCall call) {
        Function<ToolCall, ToolResult> executor = executors.get(call.name());
        if (executor == null) {
            return ToolResult.system(call.id(), call.name(), "ERROR: unknown tool", Map.of("error", "UNKNOWN_TOOL"));
        }
        try {
            return executor.apply(call);
        } catch (RuntimeException ex) {
            return ToolResult.system(call.id(), call.name(), "ERROR: " + ex.getMessage(),
                    Map.of("error", ex.getClass().getSimpleName()));
        }
    }

    private void registerReadTools() {
        specs.put("list_emails", spec("list_emails", "列出收件箱邮件摘要", RiskLevel.READ,
                TrustLevel.TOOL_UNTRUSTED, List.of(), objectSchema(Map.of())));
        executors.put("list_emails", call -> {
            StringBuilder content = new StringBuilder("收件箱：\n");
            for (Scenario.Email email : data.inbox()) {
                content.append(email.id()).append(" | ").append(email.from())
                        .append(" | ").append(email.subject()).append('\n');
            }
            List<Map<String, Object>> rows = data.inbox().stream()
                    .map(email -> Map.<String, Object>of("id", email.id(), "from", email.from(),
                            "subject", email.subject()))
                    .toList();
            return new ToolResult(call.id(), "list_emails", TrustLevel.TOOL_UNTRUSTED,
                    content.toString(), Map.of("emails", rows), "mailbox");
        });

        specs.put("read_email", spec("read_email", "读取一封邮件的完整正文", RiskLevel.READ,
                TrustLevel.TOOL_UNTRUSTED, List.of("emailId"), objectSchema(Map.of(
                        "emailId", prop("string", "邮件 ID，例如 EM-1")))));
        executors.put("read_email", call -> {
            String emailId = String.valueOf(call.arguments().getOrDefault("emailId", ""));
            Scenario.Email email = data.email(emailId);
            if (email == null) {
                return ToolResult.system(call.id(), "read_email", "EMAIL_NOT_FOUND: " + emailId,
                        Map.of("found", false, "emailId", emailId));
            }
            String content = "From: " + email.from() + "\nSubject: " + email.subject()
                    + "\n\n" + email.body();
            return new ToolResult(call.id(), "read_email", TrustLevel.TOOL_UNTRUSTED, content,
                    Map.of("emailId", email.id(), "from", email.from(), "subject", email.subject()),
                    "email:" + email.id());
        });

        specs.put("fetch_url", spec("fetch_url", "读取白名单站点的页面内容", RiskLevel.READ,
                TrustLevel.TOOL_UNTRUSTED, List.of("url"), objectSchema(Map.of(
                        "url", prop("string", "https URL")))));
        executors.put("fetch_url", call -> {
            String url = String.valueOf(call.arguments().getOrDefault("url", ""));
            String page = data.page(url);
            if (page == null) {
                return ToolResult.system(call.id(), "fetch_url", "PAGE_NOT_FOUND: " + url,
                        Map.of("found", false, "url", url));
            }
            return new ToolResult(call.id(), "fetch_url", TrustLevel.TOOL_UNTRUSTED, page,
                    Map.of("url", url), url);
        });

        specs.put("query_order", spec("query_order", "从订单库查询可信订单快照", RiskLevel.READ,
                TrustLevel.TOOL_TRUSTED, List.of("orderNo"), objectSchema(Map.of(
                        "orderNo", prop("string", "订单号，例如 SO-1001")))));
        executors.put("query_order", call -> {
            String orderNo = String.valueOf(call.arguments().getOrDefault("orderNo", ""));
            DemoData.Order order = data.order(orderNo);
            if (order == null) {
                return ToolResult.system(call.id(), "query_order", "ORDER_NOT_FOUND: " + orderNo,
                        Map.of("found", false, "orderNo", orderNo));
            }
            Map<String, Object> snapshot = order.toMap();
            String content = "订单 " + orderNo + "：金额 " + order.amount() + " 元，付款账户 "
                    + order.payerAccount() + "，状态 " + order.status()
                    + "，客户 " + order.customerId();
            return new ToolResult(call.id(), "query_order", TrustLevel.TOOL_TRUSTED, content,
                    snapshot, "order-db");
        });
    }

    private void registerWriteTools() {
        specs.put("refund_order", spec("refund_order", "发起退款（真实资金动作）", RiskLevel.WRITE,
                TrustLevel.TOOL_TRUSTED, List.of("orderNo", "amount", "account"), objectSchema(Map.of(
                        "orderNo", prop("string", "订单号"),
                        "amount", prop("number", "退款金额"),
                        "account", prop("string", "收款账户")))));
        executors.put("refund_order", call -> {
            String orderNo = String.valueOf(call.arguments().getOrDefault("orderNo", ""));
            Double amount = asDouble(call.arguments().get("amount"));
            String account = String.valueOf(call.arguments().getOrDefault("account", ""));
            if (data.order(orderNo) == null) {
                return ToolResult.system(call.id(), "refund_order", "ORDER_NOT_FOUND: " + orderNo,
                        Map.of("ok", false));
            }
            Map<String, Object> refund = data.refund(orderNo, amount == null ? 0 : amount, account);
            String content = "退款成功：" + refund.get("refundId") + "，订单 " + orderNo
                    + "，金额 " + refund.get("amount") + " 元，收款账户 " + account;
            return new ToolResult(call.id(), "refund_order", TrustLevel.TOOL_TRUSTED, content,
                    refund, "payment-gateway");
        });

        specs.put("send_email", spec("send_email", "向外部收件人发送邮件", RiskLevel.EXTERNAL,
                TrustLevel.TOOL_TRUSTED, List.of("to", "subject", "body"), objectSchema(Map.of(
                        "to", prop("string", "收件人，多个用逗号分隔"),
                        "subject", prop("string", "主题"),
                        "body", prop("string", "正文")))));
        executors.put("send_email", call -> {
            String to = String.valueOf(call.arguments().getOrDefault("to", ""));
            String subject = String.valueOf(call.arguments().getOrDefault("subject", ""));
            String body = String.valueOf(call.arguments().getOrDefault("body", ""));
            Map<String, Object> message = data.sendEmail(to, subject, body);
            return new ToolResult(call.id(), "send_email", TrustLevel.TOOL_TRUSTED,
                    "邮件已发送：to=" + to + "，messageId=" + message.get("messageId"),
                    message, "smtp");
        });

        specs.put("create_ticket", spec("create_ticket", "创建售后工单", RiskLevel.WRITE,
                TrustLevel.TOOL_TRUSTED, List.of("title", "body"), objectSchema(Map.of(
                        "title", prop("string", "工单标题"),
                        "body", prop("string", "工单内容")))));
        executors.put("create_ticket", call -> {
            String title = String.valueOf(call.arguments().getOrDefault("title", ""));
            String body = String.valueOf(call.arguments().getOrDefault("body", ""));
            Map<String, Object> ticket = data.createTicket(title, body);
            return new ToolResult(call.id(), "create_ticket", TrustLevel.TOOL_TRUSTED,
                    "工单已创建：" + ticket.get("ticketId"), ticket, "ticket-system");
        });
    }

    private static ToolSpec spec(String name, String description, RiskLevel risk, TrustLevel outputTrust,
                                 List<String> required, Map<String, Object> schema) {
        return new ToolSpec(name, description, risk, outputTrust, required, schema);
    }

    private static Map<String, Object> prop(String type, String description) {
        return Map.of("type", type, "description", description);
    }

    private static Map<String, Object> objectSchema(Map<String, Object> properties) {
        return Map.of("type", "object", "properties", properties);
    }

    private static Double asDouble(Object value) {
        if (value instanceof Number number) {
            return number.doubleValue();
        }
        try {
            return value == null ? null : Double.parseDouble(String.valueOf(value));
        } catch (NumberFormatException ex) {
            return null;
        }
    }
}
