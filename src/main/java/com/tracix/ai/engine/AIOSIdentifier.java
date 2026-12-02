package com.tracix.ai.engine;

import com.tracix.ai.AIEngine;
import com.tracix.analytics.HostStat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AI-Powered Operating System & Hardware Classifier.
 * Uses Groq Llama 3.1 to analyze all gathered network telemetry (TTL, TCP window, ports,
 * TLS client families, mDNS/SSDP, hostnames, and application patterns) and accurately
 * determine the operating system, device hardware type, and confidence score.
 */
public class AIOSIdentifier {
    private static final Logger logger = LoggerFactory.getLogger(AIOSIdentifier.class);

    public record IdentificationResult(String os, String deviceType, String brand, String model, int confidencePercent, String reasoning) {}

    public static IdentificationResult identify(AIEngine aiEngine, HostStat host) {
        if (aiEngine == null || !aiEngine.isConfigured() || host == null) {
            return null;
        }

        StringBuilder prompt = new StringBuilder();
        prompt.append("You are an expert network systems engineer and hardware fingerprinting AI.\n");
        prompt.append("Analyze this measured local network device telemetry and classify:\n");
        prompt.append("1. The exact Operating System (e.g. Windows 11, Windows 10, Ubuntu Linux 22.04/24.04, Android 14/15, iOS 17/18, macOS Sonoma/Sequoia, Embedded Linux (IP Camera), FreeRTOS IoT, RouterOS, etc.)\n");
        prompt.append("2. Device Type (e.g. Smartphone, Workstation / PC, IP Security Camera, Smart TV, Wi-Fi Router, IoT Device, Single Board Computer)\n");
        prompt.append("3. Brand / Company (e.g. Samsung, Apple, Xiaomi, OnePlus, Google, Vivo, Oppo, Realme, Motorola, Dell, HP, TP-Link, Hikvision, etc.)\n");
        prompt.append("4. Commercial Model Name (e.g. Galaxy S23 Ultra, iPhone 14 Pro, Redmi Note 12, OnePlus 11, Pixel 7 Pro, Tapo C200, Inspiron 15, or Unknown)\n");
        prompt.append("5. Confidence Percent (50 to 99)\n");
        prompt.append("6. Concise Reasoning (1 sentence explaining why)\n\n");

        prompt.append("Telemetry:\n");
        prompt.append("- IP Address: ").append(host.getIp()).append("\n");
        prompt.append("- Discovered Hostname: ").append(host.getHostname()).append("\n");
        prompt.append("- MAC Address: ").append(host.getMacAddress()).append("\n");
        prompt.append("- Hardware Vendor (OUI): ").append(host.getVendor()).append("\n");
        prompt.append("- Initial TTL / TCP Stack: ").append(host.getTcpFingerprint()).append("\n");
        prompt.append("- Observed Active Services: ").append(host.getActiveServicesSummary()).append("\n");
        prompt.append("- Active Applications: ").append(host.getTopApplicationSummary()).append("\n");
        prompt.append("- TLS Client Family / JA3: ").append(host.getClientFamily()).append(" (").append(host.getTlsFingerprint()).append(")\n");

        if (!host.getOsEvidence().isEmpty()) {
            prompt.append("- Evidence: ").append(String.join("; ", host.getOsEvidence())).append("\n");
        }

        prompt.append("\nReturn ONLY valid JSON in this exact structure without markdown ticks or additional commentary:\n");
        prompt.append("{\"os\": \"Exact OS\", \"deviceType\": \"Device Type\", \"brand\": \"Brand\", \"model\": \"Model\", \"confidencePercent\": 92, \"reasoning\": \"Evidence summary\"}");

        try {
            String response = aiEngine.requestText(prompt.toString());
            if (response == null || response.isBlank()) return null;

            String clean = response.trim();
            if (clean.startsWith("```json")) clean = clean.substring(7);
            if (clean.startsWith("```")) clean = clean.substring(3);
            if (clean.endsWith("```")) clean = clean.substring(0, clean.length() - 3);
            clean = clean.trim();

            int osIdx = clean.indexOf("\"os\":");
            int devIdx = clean.indexOf("\"deviceType\":");
            int brandIdx = clean.indexOf("\"brand\":");
            int modelIdx = clean.indexOf("\"model\":");
            int confIdx = clean.indexOf("\"confidencePercent\":");
            int reasonIdx = clean.indexOf("\"reasoning\":");

            if (osIdx != -1) {
                String os = extractJsonString(clean, osIdx);
                String dev = devIdx != -1 ? extractJsonString(clean, devIdx) : "Generic Device";
                String brand = brandIdx != -1 ? extractJsonString(clean, brandIdx) : "-";
                String model = modelIdx != -1 ? extractJsonString(clean, modelIdx) : "-";
                int conf = 85;
                if (confIdx != -1) {
                    try {
                        String numStr = clean.substring(confIdx + 20).replaceAll("[^0-9]", " ").trim().split("\\s+")[0];
                        conf = Math.min(99, Math.max(50, Integer.parseInt(numStr)));
                    } catch (Exception ignored) {}
                }
                String reasoning = reasonIdx != -1 ? extractJsonString(clean, reasonIdx) : "Inferred from network stack telemetry";

                if (os != null && !os.equalsIgnoreCase("Unknown") && !os.isBlank()) {
                    return new IdentificationResult(os, dev, brand, model, conf, reasoning);
                }
            }
        } catch (Exception e) {
            logger.warn("AI OS identification failed for {}", host.getIp(), e);
        }
        return null;
    }

    private static String extractJsonString(String json, int keyIndex) {
        try {
            int colon = json.indexOf(':', keyIndex);
            if (colon == -1) return "Unknown";
            int firstQuote = json.indexOf('"', colon);
            if (firstQuote == -1) return "Unknown";
            int secondQuote = json.indexOf('"', firstQuote + 1);
            if (secondQuote != -1) {
                return json.substring(firstQuote + 1, secondQuote).trim();
            }
        } catch (Exception ignored) {}
        return "Unknown";
    }
}
