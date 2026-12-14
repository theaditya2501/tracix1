package com.tracix.ai.engine;

import com.tracix.ai.AIEngine;
import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.ai.prompt.HostPrompt;
import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class HostInsightEngine {
    public static AIReport generate(AIEngine aiEngine, AnalyticsService analyticsService, SecurityService securityService, String hostIp) {
        var host = analyticsService.getActiveHosts().stream().filter(h -> h.getIp().equals(hostIp)).findFirst().orElse(null);
        if (host == null) return new AIReport("Host Insights", List.of(new AIInsight("No data available.")));

        var hostConns = analyticsService.getActiveConnections().stream()
                .filter(c -> c.getSourceIp().equals(hostIp) || c.getDestinationIp().equals(hostIp)).toList();

        var hostThreats = securityService.getActiveThreats().stream()
                .filter(t -> t.getSourceIp().equals(hostIp)).toList();

        Map<String, Long> hostDomainTraffic = new HashMap<>();
        for (var conn : hostConns) {
            String domain = analyticsService.getDomainForIp(conn.getDestinationIp());
            if (domain == null) domain = analyticsService.getDomainForIp(conn.getSourceIp());
            if (domain != null) hostDomainTraffic.merge(domain, conn.getTotalBytes(), Long::sum);
        }

        if (aiEngine != null && aiEngine.isConfigured()) {
            try {
                com.tracix.ai.prompt.PromptSanitizer sanitizer = new com.tracix.ai.prompt.PromptSanitizer();
                String prompt = HostPrompt.build(host, hostConns, hostThreats, hostDomainTraffic, sanitizer);
                String rawText = aiEngine.requestText(prompt);
                if (rawText != null && !rawText.isBlank()) {
                    String unmasked = sanitizer.unmaskText(rawText);
                    List<AIInsight> insights = new ArrayList<>();
                    for (String line : unmasked.split("\n")) {
                        String cleanLine = line.replaceAll("^\\s*[-*•]\\s*", "").trim();
                        if (!cleanLine.isEmpty()) insights.add(new AIInsight(cleanLine));
                    }
                    if (!insights.isEmpty()) {
                        return new AIReport("Device Analysis: " + hostIp, insights);
                    }
                }
            } catch (Exception ignored) {
            }
        }

        return generateLocalHostAnalysis(host, hostConns, hostThreats, hostDomainTraffic);
    }

    public static AIReport generateLocalHostAnalysis(HostStat host, List<Connection> hostConns, List<Threat> hostThreats, Map<String, Long> hostDomainTraffic) {
        List<AIInsight> insights = new ArrayList<>();

        insights.add(new AIInsight(String.format(
                "Host Identity: IP %s · MAC %s · OS %s · Vendor %s",
                host.getIp(),
                host.getMacAddress() != null ? host.getMacAddress() : "Unknown",
                host.getOperatingSystem() != null ? host.getOperatingSystem() : "Unknown",
                host.getVendor() != null ? host.getVendor() : "Unknown"
        )));

        long totalBytes = hostConns.stream().mapToLong(Connection::getTotalBytes).sum();
        insights.add(new AIInsight(String.format(
                "Traffic Profile: %d active flows with %s observed data transferred.",
                hostConns.size(), formatBytes(totalBytes)
        )));

        if (!hostDomainTraffic.isEmpty()) {
            StringBuilder domains = new StringBuilder("Top Domains Contacted: ");
            hostDomainTraffic.entrySet().stream()
                    .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                    .limit(3)
                    .forEach(e -> domains.append(e.getKey()).append(" (").append(formatBytes(e.getValue())).append("), "));
            String s = domains.toString();
            if (s.endsWith(", ")) s = s.substring(0, s.length() - 2);
            insights.add(new AIInsight(s));
        }

        long activeThreats = hostThreats.stream().filter(t -> !t.isResolved()).count();
        if (activeThreats > 0) {
            insights.add(new AIInsight(String.format(
                    "Security Alerts: %d active threats originated from this host.",
                    activeThreats
            )));
            hostThreats.stream().filter(t -> !t.isResolved()).limit(2).forEach(t -> {
                insights.add(new AIInsight("• " + t.getType() + ": " + t.getDescription()));
            });
        } else {
            insights.add(new AIInsight("Security Baseline: Host behavior is normal. No malicious port scanning, brute force, or ARP anomalies recorded."));
        }

        return new AIReport("Device Analysis: " + host.getIp(), insights);
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }
}