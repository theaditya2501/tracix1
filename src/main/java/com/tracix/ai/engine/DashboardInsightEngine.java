package com.tracix.ai.engine;

import com.tracix.ai.AIEngine;
import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.ai.prompt.DashboardPrompt;
import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.HostStat;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;
import java.util.ArrayList;
import java.util.List;

public class DashboardInsightEngine {
    public static AIReport generate(AIEngine aiEngine, AnalyticsService analyticsService, SecurityService securityService) {
        if (aiEngine != null && aiEngine.isConfigured()) {
            try {
                String prompt = DashboardPrompt.build(
                        analyticsService.getActiveHosts(),
                        analyticsService.getActiveConnections(),
                        analyticsService.getTopDomains(),
                        securityService.getActiveThreats(),
                        analyticsService.getActiveSessions()
                );

                String rawText = aiEngine.requestText(prompt);
                if (rawText != null && !rawText.isBlank()) {
                    AIReport report = parseToReport("Network Dashboard Insights", rawText);
                    if (!report.getInsights().isEmpty()) {
                        return report;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return generateLocalInsights(analyticsService, securityService);
    }

    public static AIReport generateLocalInsights(AnalyticsService analyticsService, SecurityService securityService) {
        List<HostStat> hosts = analyticsService.getActiveHosts();
        List<Connection> conns = analyticsService.getActiveConnections();
        List<DomainStat> domains = analyticsService.getTopDomains();
        List<Threat> threats = securityService.getActiveThreats();

        List<AIInsight> insights = new ArrayList<>();

        insights.add(new AIInsight(String.format(
                "Network Activity: Monitoring %d active devices across %d concurrent network flows.",
                hosts.size(), conns.size()
        )));

        if (!domains.isEmpty()) {
            StringBuilder domSummary = new StringBuilder("Top Destination Domains: ");
            domains.stream().limit(3).forEach(d -> domSummary.append(d.getDomain()).append(" (").append(d.getConnectionCount()).append(" flows), "));
            String s = domSummary.toString();
            if (s.endsWith(", ")) s = s.substring(0, s.length() - 2);
            insights.add(new AIInsight(s));
        } else {
            insights.add(new AIInsight("Top Destination Domains: No external DNS traffic detected in capture window."));
        }

        long activeThreats = threats.stream().filter(t -> !t.isResolved()).count();
        if (activeThreats > 0) {
            insights.add(new AIInsight(String.format(
                    "Threat Alert: %d active security incidents require investigation on the local segment.",
                    activeThreats
            )));
        } else {
            insights.add(new AIInsight("Security Baseline: Zero active security alerts. Flow patterns conform to normal baseline profile."));
        }

        insights.add(new AIInsight("Recommendation: Continuously monitor perimeter flows and inspect encrypted TLS SNI metrics for unexpected external egress."));

        return new AIReport("Network Dashboard Insights", insights);
    }

    private static AIReport parseToReport(String title, String rawText) {
        List<AIInsight> insights = new ArrayList<>();
        if (rawText != null) {
            for (String line : rawText.split("\n")) {
                String cleanLine = line.replaceAll("^\\s*[-*•]\\s*", "").trim();
                if (!cleanLine.isEmpty()) {
                    insights.add(new AIInsight(cleanLine));
                }
            }
        }
        return new AIReport(title, insights);
    }
}