package com.tracix.ai.providers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracix.ai.AIProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;

public class GroqProvider implements AIProvider {
    private static final Logger logger = LoggerFactory.getLogger(GroqProvider.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient SHARED_HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .build();

    private final String apiKey;
    private final String model;
    private final HttpClient httpClient;

    // Item 19 & 20: Status tracking and error feedback
    private volatile int lastStatusCode = 200;
    private volatile String lastErrorMessage = "";
    private volatile long cooldownUntilMillis = 0;

    public GroqProvider(String apiKey, String model) {
        this.apiKey = apiKey != null ? apiKey.trim() : "";
        String m = (model != null && !model.trim().isEmpty()) ? model.trim() : "openai/gpt-oss-20b";
        if (m.equals("llama-3.1-8b-instant") || m.contains("llama-3.1")) {
            m = "openai/gpt-oss-20b";
        }
        this.model = m;
        this.httpClient = SHARED_HTTP_CLIENT;
    }

    @Override
    public String generateText(String prompt) {
        return generateTextWithModel(prompt, this.model);
    }

    private String generateTextWithModel(String prompt, String currentModel) {
        if (apiKey.isEmpty()) {
            this.lastErrorMessage = "Groq API key is missing. Please configure an API key in Settings.";
            logger.warn(lastErrorMessage);
            return null;
        }

        if (System.currentTimeMillis() < cooldownUntilMillis) {
            long remainingSec = (cooldownUntilMillis - System.currentTimeMillis()) / 1000;
            this.lastErrorMessage = "Groq key in cooldown (" + remainingSec + "s remaining due to rate limit).";
            logger.debug(lastErrorMessage);
            return null;
        }

        try {
            // Item 18: Jackson ObjectMapper for robust JSON payload creation
            ObjectNode root = MAPPER.createObjectNode();
            root.put("model", currentModel);
            ArrayNode messages = root.putArray("messages");
            ObjectNode userMsg = messages.addObject();
            userMsg.put("role", "user");
            userMsg.put("content", prompt);
            root.put("max_tokens", 650);
            root.put("temperature", 0.3);

            String jsonPayload = MAPPER.writeValueAsString(root);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.groq.com/openai/v1/chat/completions"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .timeout(Duration.ofSeconds(12))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            this.lastStatusCode = response.statusCode();

            // Item 19: Clear feedback for distinct API errors
            if (lastStatusCode == 200) {
                JsonNode respNode = MAPPER.readTree(response.body());
                JsonNode contentNode = respNode.at("/choices/0/message/content");
                if (!contentNode.isMissingNode() && !contentNode.isNull()) {
                    this.lastErrorMessage = "";
                    return contentNode.asText().trim();
                } else {
                    this.lastErrorMessage = "Empty content received from Groq response.";
                    logger.warn(lastErrorMessage);
                    return null;
                }
            } else if (lastStatusCode == 404) {
                // Don't guess at an alternative model name: ask the user to pick one.
                this.lastErrorMessage = "Groq model '" + currentModel + "' was not found (404). Choose an available model in Settings.";
                logger.error(lastErrorMessage);
                this.cooldownUntilMillis = System.currentTimeMillis() + (300 * 1000);
                return null;
            } else if (lastStatusCode == 401) {
                this.lastErrorMessage = "Groq API Authentication Error (401): Invalid API Key.";
                logger.error(lastErrorMessage);
                // Long cooldown on 401 invalid key
                this.cooldownUntilMillis = System.currentTimeMillis() + (300 * 1000);
                return null;
            } else if (lastStatusCode == 429) {
                this.lastErrorMessage = "Groq API Rate Limit Reached (429): Quota exceeded. Cooldown active.";
                logger.warn(lastErrorMessage);
                // 45s cooldown on 429 rate limit
                this.cooldownUntilMillis = System.currentTimeMillis() + (45 * 1000);
                return null;
            } else {
                this.lastErrorMessage = "Groq API Error (" + lastStatusCode + "): " + abbreviate(response.body(), 300);
                logger.error(lastErrorMessage);
                this.cooldownUntilMillis = System.currentTimeMillis() + (15 * 1000);
                return null;
            }

        } catch (HttpTimeoutException e) {
            this.lastStatusCode = 408;
            this.lastErrorMessage = "Groq Request Timeout: Connection to AI service timed out.";
            logger.error(lastErrorMessage);
            this.cooldownUntilMillis = System.currentTimeMillis() + (15 * 1000);
            return null;
        } catch (Exception e) {
            this.lastStatusCode = 500;
            this.lastErrorMessage = "Groq Network Error: " + e.getMessage();
            logger.error(lastErrorMessage, e);
            return null;
        }
    }

    static String abbreviate(String text, int maxChars) {
        if (text == null) return "";
        String singleLine = text.replaceAll("\\s+", " ").trim();
        return singleLine.length() <= maxChars ? singleLine : singleLine.substring(0, maxChars) + "…";
    }

    public int getLastStatusCode() { return lastStatusCode; }
    public String getLastErrorMessage() { return lastErrorMessage; }
    public boolean isRateLimited() { return System.currentTimeMillis() < cooldownUntilMillis; }
    public String getApiKey() { return apiKey; }

    @Override
    public String getName() {
        String maskedKey = apiKey.length() > 8 ? apiKey.substring(0, 4) + "..." + apiKey.substring(apiKey.length() - 4) : "key";
        return "Groq (" + model + ", " + maskedKey + ")";
    }

    public static String escapeJsonString(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder(raw.length() + 16);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        return sb.toString();
    }

    public static String extractContentFromResponse(String json) {
        if (json == null) return null;
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode choicesContent = root.at("/choices/0/message/content");
            if (!choicesContent.isMissingNode() && !choicesContent.isNull()) {
                return choicesContent.asText();
            }
            JsonNode directContent = root.get("content");
            if (directContent != null && !directContent.isNull()) {
                return directContent.asText();
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }
}