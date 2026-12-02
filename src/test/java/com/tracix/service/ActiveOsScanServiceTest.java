package com.tracix.service;

import com.tracix.analytics.HostStat;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ActiveOsScanServiceTest {

    @Test
    void identifiesUbuntuFromDirectServiceBanner() {
        HostStat host = new HostStat("192.168.1.20");

        ActiveOsScanService.applyEvidence(host, 64, List.of(22),
                Map.of(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"), null);

        assertEquals("Linux (Ubuntu)", host.getOperatingSystem());
        assertEquals("Strong direct evidence", host.getConfidenceString());
        assertTrue(host.getDetectionMethod().contains("Active"));
    }

    @Test
    void correlatesSmbAndRdpAsWindowsEvidence() {
        HostStat host = new HostStat("192.168.1.21");

        ActiveOsScanService.applyEvidence(host, 128, List.of(445, 3389), Map.of(), null);

        assertEquals("Microsoft Windows", host.getOperatingSystem());
        assertEquals("Corroborated evidence", host.getConfidenceString());
    }

    @Test
    void labelsTtlOnlyResultAsHeuristic() {
        HostStat host = new HostStat("192.168.1.22");

        ActiveOsScanService.applyEvidence(host, 128, List.of(), Map.of(), null);

        assertEquals("Windows-family network stack", host.getOperatingSystem());
        assertEquals("Limited heuristic evidence", host.getConfidenceString());
    }
}
