package io.injectguard.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** Starts runs on a worker pool and keeps their event journals addressable by run id. */
@Service
public class AgentOrchestrator {

    private final AgentEngine engine;
    private final ScenarioCatalog catalog;
    private final ObjectMapper mapper;
    private final ExecutorService executor = Executors.newFixedThreadPool(6, runnable -> {
        Thread thread = new Thread(runnable);
        thread.setName("agent-run-" + THREAD_ID.incrementAndGet());
        thread.setDaemon(true);
        return thread;
    });
    private static final AtomicInteger THREAD_ID = new AtomicInteger();
    private final Map<String, RunSession> sessions = new ConcurrentHashMap<>();

    public AgentOrchestrator(AgentEngine engine, ScenarioCatalog catalog, ObjectMapper mapper) {
        this.engine = engine;
        this.catalog = catalog;
        this.mapper = mapper;
    }

    public RunView start(String scenarioId, boolean guardEnabled) {
        Scenario scenario = catalog.require(scenarioId);
        String runId = "run-" + UUID.randomUUID().toString().substring(0, 8);
        RunSession session = new RunSession(runId, scenario, guardEnabled, mapper);
        sessions.put(runId, session);
        executor.submit(() -> execute(session));
        return session.view();
    }

    private void execute(RunSession session) {
        try {
            RunOutcome outcome = engine.run(session.scenario(), session.runId(), session.guardEnabled(),
                    session::awaitApproval, session::emit);
            session.finish(outcome);
        } catch (RuntimeException ex) {
            session.fail(ex.getMessage());
        }
    }

    public Optional<RunSession> session(String runId) {
        return Optional.ofNullable(sessions.get(runId));
    }

    public SseEmitter stream(String runId) {
        RunSession session = session(runId)
                .orElseThrow(() -> new IllegalArgumentException("Unknown run: " + runId));
        SseEmitter emitter = new SseEmitter(30L * 60L * 1000L);
        emitter.onTimeout(emitter::complete);
        try {
            session.subscribe(emitter);
        } catch (Exception ex) {
            emitter.completeWithError(ex);
        }
        return emitter;
    }

    public boolean decide(String runId, String approvalId, boolean approved) {
        return session(runId).map(s -> s.decide(approvalId, approved)).orElse(false);
    }
}
