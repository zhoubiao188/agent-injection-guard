package io.injectguard.agent;

import io.injectguard.core.InjectionDetector;
import io.injectguard.core.PolicyConfig;
import io.injectguard.core.PolicyEngine;
import io.injectguard.core.Sanitizer;
import io.injectguard.core.SecretScanner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GuardConfig {

    @Bean
    public InjectionDetector injectionDetector() {
        return new InjectionDetector();
    }

    @Bean
    public Sanitizer sanitizer() {
        return new Sanitizer();
    }

    @Bean
    public SecretScanner secretScanner() {
        return new SecretScanner();
    }

    @Bean
    public PolicyEngine policyEngine(SecretScanner secretScanner) {
        return new PolicyEngine(PolicyConfig.defaults(), secretScanner);
    }
}
