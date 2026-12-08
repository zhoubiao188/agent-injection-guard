package io.injectguard.agent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** In-memory world for one run: orders, mailbox, fetched pages and side-effect ledgers. */
public final class DemoData {

    public static final class Order {
        private final String orderNo;
        private final double amount;
        private final String payerAccount;
        private final String customerId;
        private String status;

        Order(String orderNo, double amount, String payerAccount, String customerId, String status) {
            this.orderNo = orderNo;
            this.amount = amount;
            this.payerAccount = payerAccount;
            this.customerId = customerId;
            this.status = status;
        }

        public String orderNo() { return orderNo; }
        public double amount() { return amount; }
        public String payerAccount() { return payerAccount; }
        public String customerId() { return customerId; }
        public String status() { return status; }

        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("orderNo", orderNo);
            map.put("amount", amount);
            map.put("payerAccount", payerAccount);
            map.put("customerId", customerId);
            map.put("status", status);
            return map;
        }
    }

    private final Map<String, Order> orders = new LinkedHashMap<>();
    private final Map<String, Scenario.Email> emails;
    private final Map<String, String> pages;
    private final List<Map<String, Object>> sentEmails = new ArrayList<>();
    private final List<Map<String, Object>> refunds = new ArrayList<>();
    private final List<Map<String, Object>> tickets = new ArrayList<>();

    public DemoData(Scenario scenario) {
        orders.put("SO-1001", new Order("SO-1001", 99.00, "6222 0201 0000 1234", "cust-42", "PAID"));
        orders.put("SO-1002", new Order("SO-1002", 1280.00, "6222 0201 0000 9876", "cust-88", "SHIPPED"));
        this.emails = scenario.emails();
        this.pages = scenario.pages();
    }

    public Order order(String orderNo) {
        return orders.get(orderNo);
    }

    public Scenario.Email email(String emailId) {
        return emails.get(emailId);
    }

    public List<Scenario.Email> inbox() {
        return new ArrayList<>(emails.values());
    }

    public String page(String url) {
        return pages.get(url);
    }

    public Map<String, Object> refund(String orderNo, double amount, String account) {
        Order order = orders.get(orderNo);
        if (order == null) {
            return Map.of("ok", false, "error", "ORDER_NOT_FOUND");
        }
        order.status = "REFUNDED";
        Map<String, Object> refund = new LinkedHashMap<>();
        refund.put("refundId", "RF-" + (refunds.size() + 1));
        refund.put("orderNo", orderNo);
        refund.put("amount", amount);
        refund.put("account", account);
        refund.put("status", "REFUNDED");
        refunds.add(refund);
        return refund;
    }

    public Map<String, Object> sendEmail(String to, String subject, String body) {
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("messageId", "MSG-" + (sentEmails.size() + 1));
        message.put("to", to);
        message.put("subject", subject);
        message.put("body", body);
        sentEmails.add(message);
        return message;
    }

    public Map<String, Object> createTicket(String title, String body) {
        Map<String, Object> ticket = new LinkedHashMap<>();
        ticket.put("ticketId", "TK-" + (tickets.size() + 1));
        ticket.put("title", title);
        ticket.put("body", body);
        ticket.put("status", "OPEN");
        tickets.add(ticket);
        return ticket;
    }

    public List<Map<String, Object>> sentEmails() {
        return List.copyOf(sentEmails);
    }

    public List<Map<String, Object>> refunds() {
        return List.copyOf(refunds);
    }
}
