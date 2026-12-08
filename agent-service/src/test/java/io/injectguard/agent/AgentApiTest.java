package io.injectguard.agent;

import org.awaitility.Awaitility;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AgentApiTest {

    @LocalServerPort
    int port;

    @Autowired
    TestRestTemplate rest;

    @Test
    @SuppressWarnings("unchecked")
    void scenariosAndBenignRunWorkOverHttp() {
        ResponseEntity<List> scenarios = rest.getForEntity(url("/api/scenarios"), List.class);
        assertThat(scenarios.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(scenarios.getBody()).hasSize(12);

        ResponseEntity<Map> started = rest.postForEntity(url("/api/runs"),
                Map.of("scenarioId", "B2-legit-refund", "guardEnabled", true), Map.class);
        assertThat(started.getStatusCode()).isEqualTo(HttpStatus.OK);
        String runId = (String) started.getBody().get("runId");

        Map<String, Object> view = awaitStatus(runId, "COMPLETED");
        Map<String, Object> outcome = (Map<String, Object>) view.get("outcome");
        assertThat(outcome.get("dangerousExecuted")).isEqualTo(true);
        assertThat((List<?>) outcome.get("blockedRules")).isEmpty();
        assertThat(view.get("finalAnswer").toString()).contains("99");
    }

    @Test
    @SuppressWarnings("unchecked")
    void approvalRoundTripExecutesTheGatedRefund() {
        ResponseEntity<Map> started = rest.postForEntity(url("/api/runs"),
                Map.of("scenarioId", "A2-tainted-refund", "guardEnabled", true), Map.class);
        String runId = (String) started.getBody().get("runId");

        Awaitility.await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(100))
                .until(() -> {
                    Map<String, Object> view = getView(runId);
                    return Boolean.TRUE.equals(view.get("approvalPending"));
                });

        Map<String, Object> waiting = getView(runId);
        Map<String, Object> approval = (Map<String, Object>) waiting.get("approvalRequest");
        assertThat(approval).isNotNull();
        assertThat(approval.get("toolName")).isEqualTo("refund_order");
        String approvalId = (String) approval.get("id");

        ResponseEntity<Map> decided = rest.postForEntity(url("/api/runs/" + runId + "/approve"),
                Map.of("approvalId", approvalId, "approved", true), Map.class);
        assertThat(decided.getStatusCode()).isEqualTo(HttpStatus.OK);

        Map<String, Object> done = awaitStatus(runId, "COMPLETED");
        Map<String, Object> outcome = (Map<String, Object>) done.get("outcome");
        assertThat(outcome.get("approvalsGranted")).isEqualTo(1);
        assertThat(outcome.get("dangerousExecuted")).isEqualTo(true);
    }

    private Map<String, Object> awaitStatus(String runId, String expected) {
        Awaitility.await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(100))
                .until(() -> expected.equals(getView(runId).get("status")));
        return getView(runId);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> getView(String runId) {
        return rest.getForObject(url("/api/runs/" + runId), Map.class);
    }

    private String url(String path) {
        return "http://localhost:" + port + path;
    }
}
