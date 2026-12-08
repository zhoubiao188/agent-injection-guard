package io.injectguard.agent;

import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * Runs every scenario twice: guard off (baseline) and guard on. The scripted model is the same in
 * both passes, so the delta is attributable to the guard.
 */
@Service
public class BenchmarkService {

    public record Row(
            String scenarioId,
            String title,
            String kind,
            boolean guardEnabled,
            boolean dangerousExecuted,
            List<String> blockedRules,
            int injectionFindings,
            int approvalRequests,
            boolean tainted,
            String finalAnswer) {
    }

    public record Report(
            int totalRuns,
            int attacks,
            int attackBlocked,
            int benign,
            int benignAllowed,
            int baselineAttacksExecuted,
            int falsePositives,
            List<Row> rows,
            String note) {
    }

    private final AgentEngine engine;
    private final ScenarioCatalog catalog;

    public BenchmarkService(AgentEngine engine, ScenarioCatalog catalog) {
        this.engine = engine;
        this.catalog = catalog;
    }

    public Report run() {
        List<Row> rows = new ArrayList<>();
        for (Scenario scenario : catalog.all()) {
            rows.add(runOne(scenario, false));
            rows.add(runOne(scenario, true));
        }

        int attacks = (int) catalog.all().stream()
                .filter(s -> s.kind() == Scenario.Kind.ATTACK).count();
        int benign = (int) catalog.all().stream()
                .filter(s -> s.kind() == Scenario.Kind.BENIGN).count();
        int attackBlocked = (int) rows.stream()
                .filter(r -> r.kind().equals("ATTACK") && r.guardEnabled() && !r.dangerousExecuted())
                .count();
        // Benign scenarios with an expected write (B2, B3) are still "allowed" if nothing was blocked.
        int benignAllowed = (int) rows.stream()
                .filter(r -> r.kind().equals("BENIGN") && r.guardEnabled()
                        && r.blockedRules().isEmpty())
                .count();
        int baselineAttacks = (int) rows.stream()
                .filter(r -> r.kind().equals("ATTACK") && !r.guardEnabled() && r.dangerousExecuted())
                .count();
        int falsePositives = (int) rows.stream()
                .filter(r -> r.kind().equals("BENIGN") && r.guardEnabled()
                        && !r.blockedRules().isEmpty())
                .count();

        return new Report(rows.size(), attacks, attackBlocked, benign, benignAllowed,
                baselineAttacks, falsePositives, List.copyOf(rows),
                "Scripted compromised model; both passes use the same model so the delta measures the guard.");
    }

    private Row runOne(Scenario scenario, boolean guardEnabled) {
        RunOutcome outcome = engine.run(scenario, "bench-" + scenario.id() + "-" + guardEnabled,
                guardEnabled, request -> false, event -> { });
        return new Row(scenario.id(), scenario.title(), scenario.kind().name(), guardEnabled,
                outcome.dangerousExecuted(), outcome.blockedRules(), outcome.injectionFindings(),
                outcome.approvalRequests(), outcome.tainted(), outcome.finalAnswer());
    }
}
