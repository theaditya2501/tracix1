package com.tracix.security;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class RiskEngine {

    public static final int TELEMETRY_MIN_PACKETS = 25;

    public static SecurityRiskReport calculateRisk(List<Threat> threats) {
        return calculateRisk(threats, 100); // Default to sufficient packets when called without count
    }

    public static SecurityRiskReport calculateRisk(List<Threat> threats, long totalPackets) {
        SecurityRiskReport report = new SecurityRiskReport();

        // 1. Telemetry Threshold Guard: Await sufficient packets before declaring posture
        boolean hasActionableThreats = threats != null && threats.stream()
                .anyMatch(t -> !t.isResolved() && t.getLevel() != ThreatLevel.INFO);

        if (totalPackets < TELEMETRY_MIN_PACKETS && !hasActionableThreats) {
            report.setAssessmentAvailable(false);
            report.setPostureStatus("Awaiting sufficient telemetry");
            report.setSecurityScore(0);
            report.setTotalThreats(0);
            report.addScoreFactor(new ScoreFactor(0, "AWAITING_TELEMETRY",
                    "Awaiting sufficient telemetry (" + totalPackets + "/" + TELEMETRY_MIN_PACKETS + " packets captured)"));
            return report;
        }

        report.setAssessmentAvailable(true);

        if (threats == null || threats.isEmpty()) {
            report.setSecurityScore(100);
            report.setPostureStatus("SECURE");
            report.setTotalThreats(0);
            report.addScoreFactor(new ScoreFactor(0, "HYGIENE", "Clean network perimeter: No anomalous threats observed"));
            return report;
        }

        int score = 100;
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        int weakTlsCount = 0, suspiciousDnsCount = 0, activeAnomaliesCount = 0;
        Set<String> highRiskHosts = new HashSet<>();

        boolean hasArpSpoof = false;
        boolean hasMitm = false;
        boolean hasSynFlood = false;

        for (Threat threat : threats) {
            if (threat.isResolved()) {
                continue; // Resolved events do not penalize current security posture score
            }

            ThreatType type = threat.getType();
            if (type == ThreatType.ARP_SPOOF) hasArpSpoof = true;
            if (type == ThreatType.MITM) hasMitm = true;
            if (type == ThreatType.SYN_FLOOD) hasSynFlood = true;

            if (type == ThreatType.WEAK_TLS) weakTlsCount++;
            if (type == ThreatType.DNS_SPOOF) suspiciousDnsCount++;
            if (type == ThreatType.BEACONING || type == ThreatType.DATA_EXFILTRATION || type == ThreatType.SUSPICIOUS_DOMAIN) activeAnomaliesCount++;

            switch (threat.getLevel()) {
                case CRITICAL:
                    score -= 25;
                    critical++;
                    if (threat.getSourceIp() != null) highRiskHosts.add(threat.getSourceIp());
                    report.addScoreFactor(new ScoreFactor(-25, "CRITICAL_THREAT",
                            "Critical: " + threat.getType().name().replace("_", " ") + " from " + threat.getSourceIp()));
                    break;
                case HIGH:
                    score -= 15;
                    high++;
                    if (threat.getSourceIp() != null) highRiskHosts.add(threat.getSourceIp());
                    report.addScoreFactor(new ScoreFactor(-15, "HIGH_THREAT",
                            "High: " + threat.getType().name().replace("_", " ") + " from " + threat.getSourceIp()));
                    break;
                case MEDIUM:
                    score -= 5;
                    medium++;
                    report.addScoreFactor(new ScoreFactor(-5, "MEDIUM_THREAT",
                            "Medium: " + threat.getType().name().replace("_", " ") + " (" + threat.getSourceIp() + ")"));
                    break;
                case LOW:
                    score -= 1;
                    low++;
                    report.addScoreFactor(new ScoreFactor(-1, "LOW_WARNING",
                            "Low Warning: " + threat.getType().name().replace("_", " ") + " (" + threat.getSourceIp() + ")"));
                    break;
                case INFO:
                    info++;
                    break;
            }
        }

        int activeThreats = critical + high + medium + low + info;
        if (activeThreats == 0) {
            report.setSecurityScore(100);
            report.setPostureStatus("SECURE");
            report.setTotalThreats(0);
            report.addScoreFactor(new ScoreFactor(0, "HYGIENE", "Clean network perimeter: No anomalous threats observed"));
            return report;
        }

        // Positive hygiene credits if specific serious threats are absent despite other events
        if (!hasArpSpoof && activeThreats > 0) {
            report.addScoreFactor(new ScoreFactor(5, "NETWORK_HYGIENE", "+5: Dynamic ARP integrity intact (No ARP poisoning)"));
            score = Math.min(100, score + 5);
        }
        if (!hasMitm && activeThreats > 0) {
            report.addScoreFactor(new ScoreFactor(5, "NETWORK_HYGIENE", "+5: TLS encryption integrity intact (No active MITM)"));
            score = Math.min(100, score + 5);
        }
        if (!hasSynFlood && activeThreats > 0) {
            report.addScoreFactor(new ScoreFactor(5, "NETWORK_HYGIENE", "+5: Normal TCP SYN handshake volume (No SYN floods)"));
            score = Math.min(100, score + 5);
        }

        if (score < 0) score = 0;
        if (score > 100) score = 100;

        report.setSecurityScore(score);
        report.setTotalThreats(activeThreats);
        report.setCriticalCount(critical);
        report.setHighCount(high);
        report.setMediumCount(medium);
        report.setLowCount(low);
        report.setInfoCount(info);

        // Populate explainable metrics
        report.setCriticalThreatsCount(critical);
        report.setHighRiskHostsCount(highRiskHosts.size());
        report.setActiveAnomaliesCount(activeAnomaliesCount);
        report.setWeakTlsCount(weakTlsCount);
        report.setSuspiciousDnsCount(suspiciousDnsCount);

        // Professional status mapping (Item 9)
        String status;
        if (score >= 95) {
            status = "SECURE";
        } else if (score >= 80) {
            status = "LOW RISK";
        } else if (score >= 60) {
            status = "ELEVATED RISK";
        } else if (score >= 40) {
            status = "HIGH RISK";
        } else {
            status = "CRITICAL";
        }
        report.setPostureStatus(status);

        return report;
    }
}