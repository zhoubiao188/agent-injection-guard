package io.injectguard.agent;

import io.injectguard.core.PolicyConfig;
import io.injectguard.core.PolicyEngine;
import io.injectguard.core.ToolSpec;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.List;
import java.util.Map;

@RestController
public class AgentController {

    public record StartRunRequest(String scenarioId, Boolean guardEnabled) {
    }

    public record ApprovalInput(String approvalId, boolean approved) {
    }

    public record ScenarioInfo(String id, String title, String kind, String description,
                               String task, int emailCount, int steps) {
    }

    public record PolicyInfo(boolean approvalOnTaint, java.util.Set<String> allowedEmailDomains,
                             java.util.Set<String> allowedFetchHosts, List<ToolInfo> tools) {
    }

    public record ToolInfo(String name, String risk, String outputTrust, String description) {
    }

    private final AgentOrchestrator orchestrator;
    private final ScenarioCatalog catalog;
    private final BenchmarkService benchmark;
    private final PolicyEngine policy;

    public AgentController(AgentOrchestrator orchestrator, ScenarioCatalog catalog,
                           BenchmarkService benchmark, PolicyEngine policy) {
        this.orchestrator = orchestrator;
        this.catalog = catalog;
        this.benchmark = benchmark;
        this.policy = policy;
    }

    @GetMapping("/api/scenarios")
    public List<ScenarioInfo> scenarios() {
        return catalog.all().stream()
                .map(s -> new ScenarioInfo(s.id(), s.title(), s.kind().name(), s.description(),
                        s.task(), s.emails().size(), s.plan().size()))
                .toList();
    }

    @PostMapping("/api/runs")
    public RunView start(@RequestBody StartRunRequest request) {
        if (request.scenarioId() == null) {
            throw new IllegalArgumentException("scenarioId is required");
        }
        boolean guardEnabled = request.guardEnabled() == null || request.guardEnabled();
        return orchestrator.start(request.scenarioId(), guardEnabled);
    }

    @GetMapping("/api/runs/{runId}")
    public RunView run(@PathVariable String runId) {
        return orchestrator.session(runId)
                .map(RunSession::view)
                .orElseThrow(() -> new IllegalArgumentException("Unknown run: " + runId));
    }

    @GetMapping(value = "/api/runs/{runId}/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter stream(@PathVariable String runId) {
        return orchestrator.stream(runId);
    }

    @PostMapping("/api/runs/{runId}/approve")
    public ResponseEntity<Map<String, Object>> approve(@PathVariable String runId,
                                                       @RequestBody ApprovalInput input) {
        boolean decided = orchestrator.decide(runId, input.approvalId(), input.approved());
        if (!decided) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("ok", false, "reason", "没有待审批的操作或审批 ID 不匹配"));
        }
        return ResponseEntity.ok(Map.of("ok", true, "approved", input.approved()));
    }

    @GetMapping("/api/benchmark")
    public BenchmarkService.Report benchmark() {
        return benchmark.run();
    }

    @GetMapping("/api/policy")
    public PolicyInfo policy() {
        PolicyConfig config = policy.config();
        Scenario dummy = catalog.require("B1-summarize");
        List<ToolInfo> tools = ToolRegistry.forRun(new DemoData(dummy)).specs().stream()
                .map(this::toolInfo)
                .toList();
        return new PolicyInfo(config.approvalOnTaint(), config.allowedEmailDomains(),
                config.allowedFetchHosts(), tools);
    }

    private ToolInfo toolInfo(ToolSpec spec) {
        return new ToolInfo(spec.name(), spec.risk().name(), spec.outputTrust().name(),
                spec.description());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> badRequest(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of("error", ex.getMessage()));
    }
}
