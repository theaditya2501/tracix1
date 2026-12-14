package com.tracix.ai.engine;

import com.tracix.ai.AIEngine;
import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.ai.prompt.SecurityPrompt;
import com.tracix.controller.DashboardController;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class SecurityInsightEngine {
    public static AIReport generate(AIEngine aiEngine, SecurityService securityService, DashboardController controller) {
        if (aiEngine != null && aiEngine.isConfigured()) {
            try {
                com.tracix.ai.prompt.PromptSanitizer sanitizer = new com.tracix.ai.prompt.PromptSanitizer();
                String prompt = SecurityPrompt.build(
                        securityService.getRiskReport(),
                        securityService.getActiveThreats(),
                        controller.getTopRiskHosts(),
                        sanitizer
                );
                String rawText = aiEngine.requestText(prompt);
                if (rawText != null && !rawText.isBlank()) {
                    String unmasked = sanitizer.unmaskText(rawText);
                    List<AIInsight> insights = new ArrayList<>();
                    for (String line : unmasked.split("\n")) {
                        String cleanLine = line.replaceAll("^\\s*[-*•]\\s*", "").trim();
                        if (!cleanLine.isEmpty()) insights.add(new AIInsight(cleanLine));
                    }
                    if (!insights.isEmpty()) {
                        return new AIReport("Security Summary", insights);
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return generateLocalSecuritySummary(securityService, controller);
    }

    public static AIReport generateLocalSecuritySummary(SecurityService securityService, DashboardController controller) {
        SecurityRiskReport riskReport = securityService.getRiskReport();
        List<Threat> threats = securityService.getActiveThreats();
        Map<String, Integer> riskHosts = controller != null ? controller.getTopRiskHosts() : Map.of();

        List<AIInsight> insights = new ArrayList<>();

        int score = riskReport != null ? riskReport.getSecurityScore() : 100;
        String status = riskReport != null ? riskReport.getPostureStatus() : "SECURE";
        insights.add(new AIInsight(String.format(
                "Security Posture: Score %d/100 · Status %s", score, status
        )));

        long activeThreatCount = threats.stream().filter(t -> !t.isResolved()).count();
        if (activeThreatCount > 0) {
            insights.add(new AIInsight(String.format(
                    "Active Threats: %d unresolved security threats identified by detection engines.",
                    activeThreatCount
            )));
            threats.stream().filter(t -> !t.isResolved()).limit(3).forEach(t -> {
                insights.add(new AIInsight(String.format(
                        "• [%s] %s: %s (Source: %s)", t.getLevel(), t.getType(), t.getDescription(), t.getSourceIp()
                )));
            });
        } else {
            insights.add(new AIInsight("Active Threats: Zero unresolved threats. All network traffic adheres to expected protocol specifications."));
        }

        if (riskHosts != null && !riskHosts.isEmpty()) {
            StringBuilder hostSummary = new StringBuilder("Top Risk Hosts: ");
            riskHosts.entrySet().stream().limit(3).forEach(e -> hostSummary.append(e.getKey()).append(" (Threats: ").append(e.getValue()).append("), "));
            String s = hostSummary.toString();
            if (s.endsWith(", ")) s = s.substring(0, s.length() - 2);
            insights.add(new AIInsight(s));
        }

        insights.add(new AIInsight("Actionable Remediation: Review any suspicious hosts in the Host Inspector, and whitelist authorized scanning tools if known."));

        return new AIReport("Security Summary", insights);
    }
}