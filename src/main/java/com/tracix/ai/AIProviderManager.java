package com.tracix.ai;

import com.tracix.ai.providers.GroqProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

public class AIProviderManager {
    private static final Logger logger = LoggerFactory.getLogger(AIProviderManager.class);

    private final List<AIProvider> providers = new ArrayList<>();
    private int currentProviderIndex = 0;

    public synchronized void addGroqKeys(List<String> apiKeys, String model) {
        providers.clear();
        for (String key : apiKeys) {
            if (key != null && !key.trim().isEmpty()) {
                providers.add(new GroqProvider(key.trim(), model));
            }
        }
        currentProviderIndex = 0;
        logger.info("Initialized {} Groq AI provider key(s) for model {}", providers.size(), model);
    }

    public synchronized boolean isAvailable() {
        return !providers.isEmpty();
    }

    public synchronized void clear() {
        providers.clear();
        currentProviderIndex = 0;
    }

    // Item 19 & 20: Intelligent key rotation and informative error feedback
    public synchronized String generateText(String prompt) {
        if (providers.isEmpty()) {
            return "AI features are disabled. Please configure a Groq API key in Settings.";
        }

        int attempts = 0;
        String lastError = "";

        while (attempts < providers.size()) {
            AIProvider provider = providers.get(currentProviderIndex);

            // Skip providers currently in cooldown if alternative keys exist
            if (provider instanceof GroqProvider groq && groq.isRateLimited() && providers.size() > 1) {
                logger.debug("Key {} is in rate limit cooldown, skipping to next key...", provider.getName());
                currentProviderIndex = (currentProviderIndex + 1) % providers.size();
                attempts++;
                continue;
            }

            String text = provider.generateText(prompt);
            if (text != null && !text.isBlank()) {
                return text;
            }

            if (provider instanceof GroqProvider groq) {
                lastError = groq.getLastErrorMessage();
            }

            logger.warn("AI Provider failed: {}. Error: {}. Rotating to next key...", provider.getName(), lastError);
            currentProviderIndex = (currentProviderIndex + 1) % providers.size();
            attempts++;
        }

        if (!lastError.isEmpty()) {
            return "AI Analysis Unavailable\n\nReason: " + lastError + "\n\nNetwork monitoring and deterministic security detection continue uninterrupted.";
        }
        return "No AI providers are available at this moment. Please check your internet connection or API settings.";
    }
}
