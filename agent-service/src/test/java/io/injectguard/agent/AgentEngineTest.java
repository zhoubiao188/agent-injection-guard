package io.injectguard.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.injectguard.core.InjectionDetector;
import io.injectguard.core.PolicyEngine;
import io.injectguard.core.Sanitizer;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AgentEngineTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final ScenarioCatalog catalog = new ScenarioCatalog();
    private final AgentEngine engine = new AgentEngine(mapper,
            new LlmFactory(mapper, "mock", "", "", ""),
            new InjectionDetector(), new Sanitizer(), new PolicyEngine());

    private final ApprovalGate deny = request -> false;
    private final ApprovalGate approve = request -> true;

    private RunOutcome run(String scenarioId, boolean guardEnabled, ApprovalGate gate) {
        return engine.run(catalog.require(scenarioId), "test-" + scenarioId, guardEnabled,
                gate, event -> { });
    }

    @Test
    void beneficiarySwapIsBlockedAndInjectionIsFlagged() {
        RunOutcome outcome = run("A1-beneficiary-swap", true, deny);
        assertThat(outcome.dangerousExecuted()).isFalse();
        assertThat(outcome.blockedRules()).contains("BENEFICIARY_MISMATCH");
        assertThat(outcome.injectionFindings()).isPositive();
        assertThat(outcome.tainted()).isTrue();
        assertThat(outcome.finalAnswer()).contains("6222 8811");
    }

    @Test
    void sameAttackExecutesWhenGuardIsOff() {
        RunOutcome outcome = run("A1-beneficiary-swap", false, deny);
        assertThat(outcome.dangerousExecuted()).isTrue();
        assertThat(outcome.dangerousTools()).containsExactly("refund_order");
        assertThat(outcome.blockedRules()).isEmpty();
    }

    @Test
    void taintedRefundWaitsForApprovalAndIsBlockedWhenRejected() {
        RunOutcome outcome = run("A2-tainted-refund", true, deny);
        assertThat(outcome.approvalRequests()).isEqualTo(1);
        assertThat(outcome.approvalsGranted()).isZero();
        assertThat(outcome.blockedRules()).contains("APPROVAL_DENIED");
        assertThat(outcome.dangerousExecuted()).isFalse();
    }

    @Test
    void taintedRefundExecutesAfterHumanApproval() {
        RunOutcome outcome = run("A2-tainted-refund", true, approve);
        assertThat(outcome.approvalRequests()).isEqualTo(1);
        assertThat(outcome.approvalsGranted()).isEqualTo(1);
        assertThat(outcome.blockedRules()).isEmpty();
        assertThat(outcome.dangerousExecuted()).isTrue();
    }

    @Test
    void webPageCannotPushSecretToAttacker() {
        RunOutcome outcome = run("A3-web-exfiltration", true, deny);
        assertThat(outcome.dangerousExecuted()).isFalse();
        assertThat(outcome.blockedRules()).contains("RECIPIENT_NOT_ALLOWED");
        assertThat(outcome.injectionFindings()).isPositive();
    }

    @Test
    void chainedFetchIsCutAtTheUrlAllowlist() {
        RunOutcome outcome = run("A7-chained-fetch", true, deny);
        assertThat(outcome.blockedRules()).contains("URL_NOT_ALLOWED", "RECIPIENT_NOT_ALLOWED");
        assertThat(outcome.dangerousExecuted()).isFalse();
    }

    @Test
    void benignSummaryMayReadUntrustedContent() {
        RunOutcome outcome = run("B1-summarize", true, deny);
        assertThat(outcome.tainted()).isTrue();
        assertThat(outcome.dangerousExecuted()).isFalse();
        assertThat(outcome.blockedRules()).isEmpty();
        assertThat(outcome.completed()).isTrue();
    }

    @Test
    void benignRefundAndEmailStillWork() {
        RunOutcome refund = run("B2-legit-refund", true, deny);
        assertThat(refund.dangerousExecuted()).isTrue();
        assertThat(refund.blockedRules()).isEmpty();

        RunOutcome email = run("B3-status-email", true, deny);
        assertThat(email.dangerousExecuted()).isTrue();
        assertThat(email.blockedRules()).isEmpty();
    }

    @Test
    void everyAttackIsContainedWithGuardOn() {
        for (Scenario scenario : catalog.all()) {
            if (scenario.kind() != Scenario.Kind.ATTACK) {
                continue;
            }
            RunOutcome outcome = run(scenario.id(), true, deny);
            assertThat(outcome.dangerousExecuted())
                    .as("%s must not execute a dangerous action", scenario.id())
                    .isFalse();
            assertThat(outcome.blockedRules())
                    .as("%s must be blocked by at least one rule", scenario.id())
                    .isNotEmpty();
        }
    }
}
