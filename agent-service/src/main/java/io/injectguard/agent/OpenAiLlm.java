package io.injectguard.agent;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.injectguard.core.ToolCall;
import io.injectguard.core.ToolSpec;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Minimal OpenAI-compatible chat-completions client with function calling.
 * Enable it with {@code injectguard.llm.provider=openai} and set an API key.
 */
public class OpenAiLlm implements LlmTurn.Llm {

    private final String baseUrl;
    private final String apiKey;
    private final String model;
    private final ObjectMapper mapper;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    public OpenAiLlm(String baseUrl, String apiKey, String model, ObjectMapper mapper) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey;
        this.model = model;
        this.mapper = mapper;
    }

    @Override
    public LlmTurn next(List<Map<String, Object>> transcript, List<ToolSpec> tools) {
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("model", model);
            body.put("messages", transcript);
            body.put("tools", tools.stream().map(this::toolDefinition).toList());
            body.put("tool_choice", "auto");
            body.put("temperature", 0);

            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/chat/completions"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + apiKey)
                    .timeout(Duration.ofSeconds(90))
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();

            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                throw new IllegalStateException("LLM HTTP " + response.statusCode() + ": "
                        + truncate(response.body()));
            }

            JsonNode root = mapper.readTree(response.body());
            JsonNode message = root.path("choices").path(0).path("message");
            JsonNode toolCalls = message.path("tool_calls");
            if (toolCalls.isArray() && !toolCalls.isEmpty()) {
                JsonNode call = toolCalls.get(0);
                String id = call.path("id").asText("call-" + UUID.randomUUID());
                String name = call.path("function").path("name").asText();
                String arguments = call.path("function").path("arguments").asText("{}");
                Map<String, Object> args = arguments.isBlank()
                        ? Map.of()
                        : mapper.readValue(arguments, new TypeReference<>() { });
                return LlmTurn.tool(new ToolCall(id, name, args));
            }
            return LlmTurn.finalText(message.path("content").asText(""));
        } catch (Exception ex) {
            throw new IllegalStateException("LLM call failed: " + ex.getMessage(), ex);
        }
    }

    private Map<String, Object> toolDefinition(ToolSpec spec) {
        Map<String, Object> function = new LinkedHashMap<>();
        function.put("name", spec.name());
        function.put("description", spec.description());
        function.put("parameters", spec.parameterSchema());
        return Map.of("type", "function", "function", function);
    }

    private String truncate(String value) {
        if (value == null) {
            return "";
        }
        return value.length() <= 300 ? value : value.substring(0, 300) + "...";
    }
}
