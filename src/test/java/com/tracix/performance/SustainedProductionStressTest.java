package com.tracix.performance;

import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;
import com.tracix.security.ThreatEngine;
import com.tracix.security.ThreatLevel;
import com.tracix.security.ThreatType;
import com.tracix.security.detectors.BeaconDetector;
import com.tracix.ai.engine.DashboardInsightEngine;
import com.tracix.ai.engine.ReportInsightEngine;
import com.tracix.ai.engine.SecurityInsightEngine;
import com.tracix.ai.model.AIReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

class SustainedProductionStressTest {

    @Test
    @DisplayName("Sustained stream of 50,000 packets produces zero OOM and bounded memory state")
    void testSustainedPacketStreamMemoryStability() {
        AnalyticsService analytics = new AnalyticsService();
        SecurityService security = new SecurityService();

        // 50,000 packets: variety of TCP, UDP, DNS, Multicast
        for (int i = 0; i < 50_000; i++) {
            int hostIdx = i % 250;
            String srcIp = "192.168.1." + hostIdx;
            String dstIp;
            String proto;
            String info;
            int length = 64 + (i % 512);

            int type = i % 5;
            if (type == 0) {
                dstIp = "142.250.190." + (i % 50);
                proto = "TCP";
                info = "Seq=100 Ack=200 Len=" + length;
            } else if (type == 1) {
                dstIp = "224.0.0.251";
                proto = "UDP";
                info = "Standard query 0x1234 PTR _workstation._tcp.local";
            } else if (type == 2) {
                dstIp = "239.255.255.250";
                proto = "UDP";
                info = "M-SEARCH * HTTP/1.1";
            } else if (type == 3) {
                dstIp = "8.8.8.8";
                proto = "UDP";
                info = "Standard query A domain" + (i % 200) + ".com";
            } else {
                dstIp = "10.0.0.1";
                proto = "TCP";
                info = "Flags [S], seq 1";
            }

            CapturedPacket pkt = new CapturedPacket(
                    i + 1, "12:00:00",
                    srcIp, String.valueOf(10000 + (i % 1000)),
                    dstIp, String.valueOf(80 + (i % 100)),
                    proto, info, length, null
            );

            analytics.processPacket(pkt);
            security.processPacket(pkt, analytics.getActiveConnections());
        }

        // Verify analytics remains strictly bounded
        assertTrue(analytics.getActiveConnections().size() <= 10_000, "Connections must be bounded <= 10,000");
        assertTrue(analytics.getActiveSessions().size() <= 5_000, "Sessions must be bounded <= 5,000");
        assertTrue(analytics.getActiveHosts().size() <= 1_000, "Hosts must be bounded <= 1,000");

        // Verify threat engine remains strictly bounded
        assertTrue(security.getActiveThreats().size() <= 200, "ThreatEngine must bound active threats to <= 200");
    }

    @Test
    @DisplayName("Multicast and local discovery (mDNS, SSDP, LLMNR, IPv6 all-nodes, solicited-node) do not trigger BEACONING threats")
    void testMulticastAndDiscoveryNotFlaggedAsBeaconing() {
        ThreatEngine threatEngine = new ThreatEngine();
        BeaconDetector detector = new BeaconDetector(threatEngine);

        // Build active connections targeting multicast addresses and discovery ports
        List<Connection> connections = new ArrayList<>();
        String[] multicastDsts = {
                "224.0.0.251",        // IPv4 mDNS
                "ff02::fb",           // IPv6 mDNS
                "ff02::1",            // IPv6 All Nodes Multicast
                "ff02::1:ffa0:1234",   // IPv6 Solicited-Node Multicast
                "239.255.255.250",    // IPv4 SSDP
                "224.0.0.252"         // IPv4 LLMNR
        };
        String[] discoveryPorts = {"5353", "5353", "5353", "5353", "1900", "5355"};

        for (int i = 0; i < multicastDsts.length; i++) {
            Connection conn = new Connection("192.168.1.50", multicastDsts[i], "50000", discoveryPorts[i], "UDP");
            // Simulate 5 packets and 1000 bytes
            for (int p = 0; p < 5; p++) {
                conn.addPacket("192.168.1.50", 200);
            }
            connections.add(conn);
        }

        CapturedPacket dummyPkt = new CapturedPacket(
                1, "12:00:00",
                "192.168.1.50", "50000",
                "224.0.0.251", "5353",
                "UDP", "mDNS query", 120, null
        );

        // Run processPacket multiple times past the counter trigger threshold (every 50 packets)
        for (int i = 0; i < 150; i++) {
            detector.processPacket(dummyPkt, connections);
        }

        assertTrue(threatEngine.getActiveThreats().isEmpty(),
                "Legitimate multicast/discovery connections must never trigger BEACONING alerts");
    }

    @Test
    @DisplayName("Real suspicious unicast C2 communication triggers BEACONING threat alert")
    void testRealUnicastTriggersBeaconingAlert() {
        ThreatEngine threatEngine = new ThreatEngine();
        BeaconDetector detector = new BeaconDetector(threatEngine);

        // Simulate connection alive for 120 seconds with low byte transfer to an external unicast IP
        long historicalStart = System.currentTimeMillis() - 120_000;
        Connection suspiciousConn = new Connection(
                "192.168.1.100", "203.0.113.55",
                "49152", "4444", "TCP", historicalStart
        );
        for (int p = 0; p < 5; p++) {
            suspiciousConn.addPacket("192.168.1.100", 60);
        }

        List<Connection> connections = List.of(suspiciousConn);

        CapturedPacket dummyPkt = new CapturedPacket(
                1, "12:00:00",
                "192.168.1.100", "49152",
                "203.0.113.55", "4444",
                "TCP", "Seq=100", 60, null
        );

        // Process 50 packets to trigger the periodic beacon detector evaluation
        for (int i = 0; i < 50; i++) {
            detector.processPacket(dummyPkt, connections);
        }

        List<Threat> threats = threatEngine.getActiveThreats();
        assertFalse(threats.isEmpty(), "BeaconDetector must alert on persistent low-bandwidth external unicast flow");
        Threat beaconThreat = threats.get(0);
        assertEquals(ThreatType.BEACONING, beaconThreat.getType());
        assertEquals(ThreatLevel.MEDIUM, beaconThreat.getLevel());
        assertEquals("192.168.1.100", beaconThreat.getSourceIp());
        assertTrue(beaconThreat.getDescription().contains("203.0.113.55"));
    }

    @Test
    @DisplayName("ThreatEngine aggregates repeat occurrences into single Threat and enforces MAX_ACTIVE_THREATS")
    void testThreatAggregationAndEngineBoundingUnderStorm() {
        ThreatEngine engine = new ThreatEngine();

        // Phase 1: Test repeat aggregation with 50 distinct sources (repeated 20 times each)
        for (int i = 0; i < 1_000; i++) {
            String srcIp = "192.168.1." + (i % 50);
            CapturedPacket pkt = new CapturedPacket(
                    i + 1, "12:00:00",
                    srcIp, "4444",
                    "10.0.0.1", "80",
                    "TCP", "Malicious activity", 200, null
            );
            Threat t = new Threat(
                    ThreatType.INSECURE_HTTP,
                    ThreatLevel.LOW,
                    srcIp,
                    "Insecure HTTP communication",
                    pkt
            );
            engine.addThreat(t);
        }

        List<Threat> active = engine.getActiveThreats();
        assertEquals(50, active.size(), "Should have exactly 50 distinct threats");
        for (Threat t : active) {
            assertEquals(20, t.getOccurrences(), "Each threat should have aggregated exactly 20 occurrences");
        }

        // Phase 2: Test MAX_ACTIVE_THREATS bounding by adding 300 completely distinct sources
        for (int i = 0; i < 300; i++) {
            String srcIp = "10.100." + (i / 256) + "." + (i % 256);
            Threat t = new Threat(
                    ThreatType.INSECURE_HTTP,
                    ThreatLevel.LOW,
                    srcIp,
                    "Distinct source",
                    null
            );
            engine.addThreat(t);
        }

        assertTrue(engine.getActiveThreats().size() <= 200, "ThreatEngine must enforce MAX_ACTIVE_THREATS = 200");
    }

    @Test
    @DisplayName("Connection traffic history is thread-safe and capped at 30 samples")
    void testConnectionTrafficHistoryBoundedAndThreadSafe() throws Exception {
        Connection conn = new Connection("192.168.1.100", "1.1.1.1", "5555", "443", "TCP");

        int threadCount = 8;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        for (int t = 0; t < threadCount; t++) {
            final double rate = (t + 1) * 1000.0;
            futures.add(executor.submit(() -> {
                try {
                    latch.await();
                    for (int i = 0; i < 500; i++) {
                        conn.addTrafficSample(rate + i);
                        List<Double> snapshot = conn.getTrafficHistorySnapshot();
                        assertTrue(snapshot.size() <= 30, "Snapshot size must never exceed 30");
                    }
                } catch (InterruptedException ignored) {
                }
            }));
        }

        latch.countDown();
        for (Future<?> f : futures) {
            f.get(5, TimeUnit.SECONDS);
        }
        executor.shutdown();

        List<Double> finalHistory = conn.getTrafficHistorySnapshot();
        assertEquals(30, finalHistory.size(), "Traffic history should be bounded at exactly 30 samples");
    }

    @Test
    @DisplayName("Report and Insight engines generate comprehensive deterministic local reports when offline")
    void testStandaloneOfflineReportGeneration() {
        AnalyticsService analytics = new AnalyticsService();
        SecurityService security = new SecurityService();

        // Feed sample packet
        CapturedPacket pkt = new CapturedPacket(
                1, "12:00:00",
                "192.168.1.100", "50000",
                "142.250.190.46", "443",
                "TCP", "TLS Client Hello", 512, null
        );
        analytics.processPacket(pkt);
        security.processPacket(pkt, analytics.getActiveConnections());

        // Test ReportInsightEngine with null AIEngine (standalone offline mode)
        AIReport report = ReportInsightEngine.generate(null, analytics, security);
        assertNotNull(report);
        assertEquals("Network Security Assessment", report.getTitle());
        assertFalse(report.getInsights().isEmpty(), "Report insights must not be empty");
        assertTrue(report.getInsights().size() >= 5, "Report must contain all structured telemetry sections");

        // Verify key deterministic elements are present in the report
        boolean hasSummary = report.getInsights().stream().anyMatch(i -> i.getContent().contains("EXECUTIVE SUMMARY") || i.getContent().contains("STATUS:"));
        boolean hasTelemetry = report.getInsights().stream().anyMatch(i -> i.getContent().contains("OBSERVED TELEMETRY"));
        boolean hasFindings = report.getInsights().stream().anyMatch(i -> i.getContent().contains("DETERMINISTIC SECURITY FINDINGS"));
        boolean hasRecommendations = report.getInsights().stream().anyMatch(i -> i.getContent().contains("ACTIONABLE REMEDIATIONS"));

        assertTrue(hasSummary, "Executive summary must be present");
        assertTrue(hasTelemetry, "Observed telemetry must be present");
        assertTrue(hasFindings, "Deterministic findings must be present");
        assertTrue(hasRecommendations, "Actionable remediations must be present");

        // Test DashboardInsightEngine offline
        AIReport dashReport = DashboardInsightEngine.generate(null, analytics, security);
        assertNotNull(dashReport);
        assertFalse(dashReport.getInsights().isEmpty(), "Dashboard insights must not be empty");

        // Test SecurityInsightEngine offline
        AIReport secReport = SecurityInsightEngine.generate(null, security, null);
        assertNotNull(secReport);
        assertFalse(secReport.getInsights().isEmpty(), "Security summary must not be empty");
    }

    @Test
    @DisplayName("HostManager bounds active hosts to MAX_HOSTS = 2,000 under large subnet scan")
    void testHostCapacityBoundingUnderLargeSubnetScan() {
        AnalyticsService analytics = new AnalyticsService();

        // Simulate a scan of 2,500 distinct hosts
        for (int i = 0; i < 2_500; i++) {
            String srcIp = "10.0." + (i / 256) + "." + (i % 256);
            CapturedPacket pkt = new CapturedPacket(
                    i + 1, "12:00:00",
                    srcIp, "12345",
                    "192.168.1.1", "80",
                    "TCP", "SYN", 64, null
            );
            analytics.processPacket(pkt);
        }

        assertTrue(analytics.getActiveHosts().size() <= 2_000,
                "HostManager must cap active hosts to MAX_HOSTS = 2,000 under subnet sweep");
    }
}
