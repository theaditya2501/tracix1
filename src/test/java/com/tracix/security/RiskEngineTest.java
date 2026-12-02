package com.tracix.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RiskEngineTest {

    @Test
    @DisplayName("Item 9: Telemetry threshold guard returns assessment unavailable before 25 packets")
    void testTelemetryGuardLowPackets() {
        List<Threat> emptyThreats = new ArrayList<>();

        // 0 packets captured
        SecurityRiskReport report0 = RiskEngine.calculateRisk(emptyThreats, 0);
        assertFalse(report0.isAssessmentAvailable());
        assertEquals("Awaiting sufficient telemetry", report0.getPostureStatus());
        assertEquals(0, report0.getSecurityScore());

        // 24 packets captured (just below 25)
        SecurityRiskReport report24 = RiskEngine.calculateRisk(emptyThreats, 24);
        assertFalse(report24.isAssessmentAvailable());
        assertEquals("Awaiting sufficient telemetry", report24.getPostureStatus());

        // 25 packets captured (threshold reached)
        SecurityRiskReport report25 = RiskEngine.calculateRisk(emptyThreats, 25);
        assertTrue(report25.isAssessmentAvailable());
        assertEquals("SECURE", report25.getPostureStatus());
        assertEquals(100, report25.getSecurityScore());
    }

    @Test
    @DisplayName("Item 9: Clean network with sufficient packets scores 100 with SECURE status")
    void testCleanNetworkScore() {
        SecurityRiskReport report = RiskEngine.calculateRisk(List.of(), 100);
        assertTrue(report.isAssessmentAvailable());
        assertEquals(100, report.getSecurityScore());
        assertEquals("SECURE", report.getPostureStatus());
        assertEquals(0, report.getTotalThreats());
        assertEquals(0, report.getCriticalThreatsCount());
        assertEquals(0, report.getHighRiskHostsCount());
    }

    @Test
    @DisplayName("Item 9: Explainable score degradation and factor counting")
    void testScoreDegradationAndFactors() {
        List<Threat> threats = new ArrayList<>();
        // 1 Critical Threat (-25)
        threats.add(new Threat(ThreatType.ARP_SPOOF, ThreatLevel.CRITICAL, "192.168.1.100", "ARP spoof", null));
        // 1 High Threat (-15)
        threats.add(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "192.168.1.200", "Port scan", null));
        // 1 Medium Threat (-5)
        threats.add(new Threat(ThreatType.DNS_SPOOF, ThreatLevel.MEDIUM, "192.168.1.200", "DNS anomaly", null));
        // 1 Low Threat (-1)
        threats.add(new Threat(ThreatType.WEAK_TLS, ThreatLevel.LOW, "192.168.1.100", "TLS 1.0", null));

        SecurityRiskReport report = RiskEngine.calculateRisk(threats, 500);

        assertTrue(report.isAssessmentAvailable());
        assertEquals(4, report.getTotalThreats());
        assertEquals(1, report.getCriticalCount());
        assertEquals(1, report.getHighCount());
        assertEquals(1, report.getMediumCount());
        assertEquals(1, report.getLowCount());

        // Check explainable factor counts
        assertEquals(1, report.getCriticalThreatsCount());
        assertEquals(2, report.getHighRiskHostsCount()); // 192.168.1.100 and 192.168.1.200
        assertEquals(1, report.getWeakTlsCount());
        assertEquals(1, report.getSuspiciousDnsCount());

        // Hygiene credits: +5 for no MITM, +5 for no SYN flood
        // Base: 100 - 25 - 15 - 5 - 1 = 54 + 10 (hygiene) = 64
        assertEquals(64, report.getSecurityScore());
        assertEquals("ELEVATED RISK", report.getPostureStatus());
    }

    @Test
    @DisplayName("Item 9: Posture status scale mapping")
    void testPostureStatusLevels() {
        // SECURE (>= 95)
        SecurityRiskReport secureReport = RiskEngine.calculateRisk(List.of(), 100);
        assertEquals("SECURE", secureReport.getPostureStatus());

        // LOW RISK (80-94): e.g. 1 High (-15) + hygiene credits (+15) clamped to 100 -> or 1 High (-15) + 1 Low (-1) + hygiene
        List<Threat> lowRiskThreats = List.of(
                new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Scan", null),
                new Threat(ThreatType.INSECURE_HTTP, ThreatLevel.LOW, "10.0.0.2", "HTTP", null),
                new Threat(ThreatType.WEAK_TLS, ThreatLevel.LOW, "10.0.0.3", "Weak TLS", null),
                new Threat(ThreatType.BEACONING, ThreatLevel.LOW, "10.0.0.4", "Beaconing", null)
        );
        // 100 - 15 - 1 - 1 - 1 = 82 + 15 (hygiene: no arp, no mitm, no syn) = 97 -> SECURE
        // Let's test CRITICAL status (< 40)
        List<Threat> critThreats = List.of(
                new Threat(ThreatType.ARP_SPOOF, ThreatLevel.CRITICAL, "10.0.0.1", "ARP", null),
                new Threat(ThreatType.MITM, ThreatLevel.CRITICAL, "10.0.0.2", "MITM", null),
                new Threat(ThreatType.SYN_FLOOD, ThreatLevel.CRITICAL, "10.0.0.3", "SYN", null),
                new Threat(ThreatType.DATA_EXFILTRATION, ThreatLevel.CRITICAL, "10.0.0.4", "Exfil", null)
        );
        // 100 - 25*4 = 0 (no hygiene credits because all 3 hygiene threats present)
        SecurityRiskReport critReport = RiskEngine.calculateRisk(critThreats, 500);
        assertEquals(0, critReport.getSecurityScore());
        assertEquals("CRITICAL", critReport.getPostureStatus());
    }

    @Test
    @DisplayName("Item 7: Resolved threats do not penalize current security posture")
    void testResolvedThreatsExcludedFromScore() {
        Threat resolvedThreat = new Threat(ThreatType.ARP_SPOOF, ThreatLevel.CRITICAL, "192.168.1.100", "Resolved ARP", null);
        resolvedThreat.setStatus(ThreatStatus.RESOLVED);

        SecurityRiskReport report = RiskEngine.calculateRisk(List.of(resolvedThreat), 100);
        assertEquals(100, report.getSecurityScore());
        assertEquals(0, report.getCriticalCount());
        assertEquals("SECURE", report.getPostureStatus());
    }
}
