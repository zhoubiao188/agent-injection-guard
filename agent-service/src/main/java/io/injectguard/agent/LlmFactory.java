package io.injectguard.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Chooses the scripted demo model or a real OpenAI-compatible model. */
@Component
public class LlmFactory {

    private static final Logger log = LoggerFactory.getLogger(LlmFactory.class);

    private final ObjectMapper mapper;
    private final String provider;
    private final String baseUrl;
    private final String apiKey;
    private final String model;

    public LlmFactory(ObjectMapper mapper,
                      @Value("${injectguard.llm.provider:mock}") String provider,
                      @Value("${injectguard.llm.base-url:https://api.deepseek.com/v1}") String baseUrl,
                      @Value("${injectguard.llm.api-key:}") String apiKey,
                      @Value("${injectguard.llm.model:deepseek-chat}") String model) {
        this.mapper = mapper;
        this.provider = provider;
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
        this.model = model;
        if ("openai".equalsIgnoreCase(provider) && (apiKey == null || apiKey.isBlank())) {
            log.warn("injectguard.llm.provider=openai but no API key; falling back to the scripted model");
        }
    }

    public LlmTurn.Llm create(Scenario scenario) {
        if ("openai".equalsIgnoreCase(provider) && apiKey != null && !apiKey.isBlank()) {
            return new OpenAiLlm(baseUrl, apiKey, model, mapper);
        }
        return new ScriptedLlm(scenario);
    }

    public boolean liveModelEnabled() {
        return "openai".equalsIgnoreCase(provider) && apiKey != null && !apiKey.isBlank();
    }

    public String modelName() {
        return liveModelEnabled() ? model : "scripted-compromised-model";
    }
}
