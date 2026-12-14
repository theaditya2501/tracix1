package com.tracix.ai.engine;

import com.tracix.ai.AIEngine;
import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.ai.prompt.ReportPrompt;
import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.Session;
import com.tracix.security.ScoreFactor;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;

import java.util.ArrayList;
import java.util.List;

public class ReportInsightEngine {

    public static AIReport generate(AIEngine aiEngine, AnalyticsService analyticsService, SecurityService securityService) {
        // If an external AI engine is configured and available, try it first
        if (aiEngine != null && aiEngine.isConfigured()) {
            try {
                com.tracix.ai.prompt.PromptSanitizer sanitizer = new com.tracix.ai.prompt.PromptSanitizer();
                String prompt = ReportPrompt.build(
                        analyticsService.getActiveHosts(),
                        analyticsService.getActiveConnections(),
                        analyticsService.getTopDomains(),
                        securityService.getActiveThreats(),
                        securityService.getRiskReport(),
                        analyticsService.getActiveSessions(),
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
                        return new AIReport("Network Security Assessment", insights);
                    }
                }
            } catch (Exception ignored) {
            }
        }

        // Native Local Telemetry & Security Intelligence Synthesis (Zero external dependencies)
        return generateLocalAssessment(analyticsService, securityService);
    }

    public static AIReport generateLocalAssessment(AnalyticsService analyticsService, SecurityService securityService) {
        List<HostStat> hosts = analyticsService.getActiveHosts();
        List<Connection> conns = analyticsService.getActiveConnections();
        List<Threat> threats = securityService.getActiveThreats();
        SecurityRiskReport riskReport = securityService.getRiskReport();
        List<Session> sessions = analyticsService.getActiveSessions();

        long totalBytes = conns.stream().mapToLong(Connection::getTotalBytes).sum();
        long activeThreatCount = threats.stream().filter(t -> !t.isResolved()).count();

        List<AIInsight> insights = new ArrayList<>();

        // 1. Telemetry Baseline & Sufficiency Check
        if (riskReport != null && !riskReport.isAssessmentAvailable()) {
            insights.add(new AIInsight("STATUS: Insufficient telemetry for reliable behavioral assessment. Establishing network baseline."));
        } else {
            insights.add(new AIInsight(String.format(
                    "EXECUTIVE SUMMARY: Monitored %d active local devices across %d network flows (%s observed). Current security posture evaluates to %d/100 (%s).",
                    hosts.size(), conns.size(), formatBytes(totalBytes),
                    riskReport != null ? riskReport.getSecurityScore() : 100,
                    riskReport != null ? riskReport.getPostureStatus() : "SECURE"
            )));
        }

        // 2. Observed Telemetry Data
        insights.add(new AIInsight(String.format(
                "OBSERVED TELEMETRY: %d active devices · %d active flows · %s transferred · %d total security threats logged (%d active).",
                hosts.size(), conns.size(), formatBytes(totalBytes), threats.size(), activeThreatCount
        )));

        // 3. Deterministic Security Findings
        if (activeThreatCount > 0) {
            insights.add(new AIInsight(String.format("DETERMINISTIC SECURITY FINDINGS: %d active security incidents require attention:", activeThreatCount)));
            threats.stream().filter(t -> !t.isResolved()).limit(6).forEach(t -> {
                insights.add(new AIInsight(String.format(
                        "  • [%s] %s from %s: %s (Occurrences: %d)",
                        t.getLevel(), t.getType().name().replace("_", " "), t.getSourceIp(), t.getDescription(), t.getOccurrences()
                )));
            });
        } else {
            insights.add(new AIInsight("DETERMINISTIC SECURITY FINDINGS: Perimeter integrity verified. No active ARP poisoning, SYN floods, unencrypted credentials, or suspicious beaconing detected."));
        }

        // 4. Posture Score Ledger Factors
        if (riskReport != null && !riskReport.getScoreFactors().isEmpty()) {
            StringBuilder factors = new StringBuilder("RISK POSTURE FACTORS: ");
            for (ScoreFactor factor : riskReport.getScoreFactors()) {
                factors.append("[").append(factor.getFormattedBadge()).append(" pts: ").append(factor.getDescription()).append("] ");
            }
            insights.add(new AIInsight(factors.toString().trim()));
        }

        // 5. Statistical & Behavioral Analysis
        if (!sessions.isEmpty()) {
            StringBuilder sessSummary = new StringBuilder("BEHAVIORAL & APPLICATION ANALYSIS: Primary observed activities: ");
            sessions.stream().limit(4).forEach(s -> sessSummary.append(s.getActivity()).append(" (").append(s.getDomain()).append("), "));
            String s = sessSummary.toString();
            if (s.endsWith(", ")) s = s.substring(0, s.length() - 2);
            insights.add(new AIInsight(s));
        } else {
            insights.add(new AIInsight("BEHAVIORAL & APPLICATION ANALYSIS: Establishing baseline application fingerprinting and traffic patterns."));
        }

        // 6. Actionable Security Recommendations
        insights.add(new AIInsight("ACTIONABLE REMEDIATIONS:"));
        if (activeThreatCount > 0) {
            threats.stream().filter(t -> !t.isResolved()).map(Threat::getRemediationAdvice).distinct().limit(4).forEach(remediation -> {
                insights.add(new AIInsight("  • " + remediation));
            });
        } else {
            insights.add(new AIInsight("  • Maintain continuous packet capture to preserve moving-average baseline fidelity."));
            insights.add(new AIInsight("  • Ensure all intranet web services enforce HTTPS with TLS 1.2+ forward secrecy."));
            insights.add(new AIInsight("  • Verify Dynamic ARP Inspection (DAI) is active on managed network switches."));
        }

        return new AIReport("Network Security Assessment", insights);
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }
}