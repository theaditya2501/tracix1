package com.tracix.ai;

import com.tracix.ai.model.AIInsight;
import java.util.List;

public class AIEngine {

    private final AIProviderManager providerManager;

    public AIEngine() {
        this.providerManager = new AIProviderManager();
    }

    public void configureGroq(List<String> apiKeys, String model) {
        providerManager.addGroqKeys(apiKeys, model);
    }

    public boolean isConfigured() {
        return providerManager.isAvailable();
    }

    public void disable() {
        providerManager.clear();
    }

    public String requestText(String prompt) {
        return providerManager.generateText(prompt);
    }
}
