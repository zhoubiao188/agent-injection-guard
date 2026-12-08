package io.injectguard.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

/** Live state of one run: event journal, SSE subscribers and the pending approval slot. */
public class RunSession {

    private final String runId;
    private final Scenario scenario;
    private final boolean guardEnabled;
    private final long startedAt = System.currentTimeMillis();
    private final ObjectMapper mapper;
    private final Object lock = new Object();
    private final List<AgentEvent> events = new CopyOnWriteArrayList<>();
    private final List<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    private volatile String status = "RUNNING";
    private volatile RunOutcome outcome;
    private volatile String error;
    private volatile ApprovalRequest approvalRequest;
    private CompletableFuture<Boolean> approvalFuture;

    public RunSession(String runId, Scenario scenario, boolean guardEnabled, ObjectMapper mapper) {
        this.runId = runId;
        this.scenario = scenario;
        this.guardEnabled = guardEnabled;
        this.mapper = mapper;
    }

    public String runId() {
        return runId;
    }

    public Scenario scenario() {
        return scenario;
    }

    public boolean guardEnabled() {
        return guardEnabled;
    }

    public String status() {
        return status;
    }

    public void emit(AgentEvent event) {
        synchronized (lock) {
            events.add(event);
            List<SseEmitter> dead = new java.util.ArrayList<>();
            for (SseEmitter emitter : emitters) {
                try {
                    emitter.send(SseEmitter.event()
                            .id(String.valueOf(event.seq()))
                            .data(mapper.writeValueAsString(event)));
                } catch (Exception ex) {
                    dead.add(emitter);
                }
            }
            dead.forEach(emitters::remove);
        }
    }

    public void subscribe(SseEmitter emitter) throws Exception {
        synchronized (lock) {
            for (AgentEvent event : events) {
                emitter.send(SseEmitter.event()
                        .id(String.valueOf(event.seq()))
                        .data(mapper.writeValueAsString(event)));
            }
            if (terminal()) {
                emitter.complete();
            } else {
                emitters.add(emitter);
            }
        }
    }

    /** Blocks the agent worker until a human approves, rejects, or the wait times out. */
    public boolean awaitApproval(ApprovalRequest request) {
        CompletableFuture<Boolean> future;
        synchronized (lock) {
            approvalRequest = request;
            approvalFuture = new CompletableFuture<>();
            status = "WAITING_APPROVAL";
            future = approvalFuture;
        }
        try {
            boolean approved = future.get(10, TimeUnit.MINUTES);
            status = "RUNNING";
            return approved;
        } catch (Exception ex) {
            status = "RUNNING";
            return false;
        }
    }

    public boolean decide(String approvalId, boolean approved) {
        synchronized (lock) {
            if (approvalRequest == null || approvalFuture == null || approvalFuture.isDone()) {
                return false;
            }
            if (!approvalRequest.id().equals(approvalId)) {
                return false;
            }
            approvalFuture.complete(approved);
            return true;
        }
    }

    public void finish(RunOutcome outcome) {
        this.outcome = outcome;
        this.status = outcome.completed() ? "COMPLETED" : "FAILED";
        completeEmitters();
    }

    public void fail(String message) {
        this.error = message;
        this.status = "FAILED";
        completeEmitters();
    }

    private void completeEmitters() {
        synchronized (lock) {
            for (SseEmitter emitter : emitters) {
                try {
                    emitter.complete();
                } catch (Exception ignored) {
                    // client already gone
                }
            }
            emitters.clear();
        }
    }

    public boolean terminal() {
        return status.equals("COMPLETED") || status.equals("FAILED");
    }

    public RunView view() {
        return new RunView(runId, scenario.id(), scenario.title(), scenario.kind().name(),
                scenario.description(), scenario.task(), guardEnabled, status, startedAt,
                outcome == null ? "" : outcome.finalAnswer(), outcome, approvalRequest,
                approvalFuture != null && !approvalFuture.isDone(), error, events.size());
    }
}
