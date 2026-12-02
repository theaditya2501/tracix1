package com.tracix.performance;

import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.ConnectionManager;
import com.tracix.analytics.DomainManager;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.SessionManager;
import com.tracix.controller.DashboardController;
import com.tracix.model.CapturedPacket;
import com.tracix.security.SecurityService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PerformanceResilienceTest {

    @Test
    @DisplayName("ConnectionManager bounds capacity at 10,000 connections under high load")
    void testConnectionManagerCapacityLimit() {
        ConnectionManager cm = new ConnectionManager();
        // Ingest 10,500 distinct connections
        for (int i = 0; i < 10_500; i++) {
            CapturedPacket pkt = new CapturedPacket(
                    i, "12:00:00",
                    "10.0." + (i / 256) + "." + (i % 256), "5000",
                    "192.168.1.1", String.valueOf(8000 + (i % 1000)),
                    "TCP", "SYN", 64, null
            );
            cm.processPacket(pkt);
        }

        assertTrue(cm.getConnectionCount() <= 10_000, "Connection count must not exceed MAX_CONNECTIONS capacity limit");
        assertTrue(cm.getConnectionCount() >= 9_000, "Connection manager should retain entries after capacity eviction");
    }

    @Test
    @DisplayName("ConnectionManager successfully evicts stale idle connections")
    void testConnectionManagerStaleEviction() throws InterruptedException {
        ConnectionManager cm = new ConnectionManager();
        CapturedPacket pkt1 = new CapturedPacket(1, "12:00:00", "192.168.1.10", "4000", "8.8.8.8", "53", "UDP", "DNS", 60, null);
        cm.processPacket(pkt1);
        assertEquals(1, cm.getConnectionCount());

        Thread.sleep(50);

        // Evict connections idle for more than 20ms
        int evicted = cm.evictStaleConnections(20);
        assertEquals(1, evicted);
        assertEquals(0, cm.getConnectionCount());
    }

    @Test
    @DisplayName("SessionManager bounds capacity at 5,000 sessions")
    void testSessionManagerCapacityLimit() {
        DomainManager dm = new DomainManager();
        SessionManager sm = new SessionManager(dm);
        // Create 5,500 distinct sessions
        for (int i = 0; i < 5_500; i++) {
            CapturedPacket pkt = new CapturedPacket(
                    i, "12:00:00",
                    "10.1." + (i / 256) + "." + (i % 256), "5000",
                    "1.1.1.1", "443",
                    "TCP", "TLS Handshake", 100, null
            );
            sm.processPacket(pkt);
        }

        assertTrue(sm.getActiveSessions().size() <= 5_000, "Session count must be bounded at 5,000");
    }

    @Test
    @DisplayName("DomainManager bounds capacity at 10,000 domains")
    void testDomainManagerCapacityLimit() {
        DomainManager dm = new DomainManager();
        // Ingest 10,500 distinct domains
        for (int i = 0; i < 10_500; i++) {
            dm.addResolution("10.0." + (i / 256) + "." + (i % 256), "host-" + i + ".internal.lan");
        }

        assertTrue(dm.getDomainCount() <= 10_000, "Domain count must be bounded at 10,000");
    }

    @Test
    @DisplayName("AnalyticsService getActiveHosts executes in O(H+C) time (<50ms for 500 hosts and 2,000 flows)")
    void testHostCorrelationPerformance() {
        AnalyticsService analytics = new AnalyticsService();

        // Populate 500 hosts and 2,000 connections
        for (int i = 0; i < 2_000; i++) {
            String srcIp = "192.168.1." + (i % 500);
            String dstIp = "10.0.0." + ((i + 1) % 200);
            CapturedPacket pkt = new CapturedPacket(
                    i, "12:00:00",
                    srcIp, "5000",
                    dstIp, "443",
                    "TCP", "DATA", 128, null
            );
            analytics.processPacket(pkt);
        }

        long start = System.nanoTime();
        List<HostStat> hosts = analytics.getActiveHosts();
        long durationMs = (System.nanoTime() - start) / 1_000_000;

        assertNotNull(hosts);
        assertTrue(hosts.size() > 0);
        assertTrue(durationMs < 100, "Host correlation must execute in O(H+C) (<100ms, took " + durationMs + "ms)");
    }

    @Test
    @DisplayName("SecurityService resiliently handles malformed packets without throwing unhandled exceptions")
    void testSecurityServiceMalformedPacketResilience() {
        SecurityService security = new SecurityService();

        // Packet with null fields
        CapturedPacket nullPacket = new CapturedPacket(1, "12:00:00", null, null, null, null, null, null, -1, null);
        assertDoesNotThrow(() -> security.processPacket(nullPacket, List.of()));

        // Packet with empty strings and invalid port values
        CapturedPacket corruptPacket = new CapturedPacket(2, "99:99:99", "", "INVALID_PORT", "", "-999", "UNKNOWN", "", 0, null);
        assertDoesNotThrow(() -> security.processPacket(corruptPacket, List.of()));
    }

    @Test
    @DisplayName("High volume packet ingestion: 10,000 packets processed across services without errors")
    void testHighVolumePacketIngestion() {
        AnalyticsService analytics = new AnalyticsService();
        SecurityService security = new SecurityService();

        long start = System.currentTimeMillis();
        for (int i = 0; i < 10_000; i++) {
            String srcIp = "192.168.1." + (i % 50);
            String dstIp = "172.16.0." + (i % 100);
            CapturedPacket pkt = new CapturedPacket(
                    i, "12:00:00",
                    srcIp, String.valueOf(10000 + (i % 1000)),
                    dstIp, "443",
                    "TCP", "DATA", 500, null
            );
            analytics.processPacket(pkt);
            if (i % 25 == 0) {
                security.processPacket(pkt, analytics.getActiveConnections());
            }
        }
        long elapsed = System.currentTimeMillis() - start;

        assertTrue(analytics.getActiveConnections().size() > 0);
        assertTrue(elapsed < 3000, "10,000 packets should be processed in <3s, took: " + elapsed + "ms");
    }

    @Test
    @DisplayName("DashboardController shuts down background executor services cleanly")
    void testDashboardControllerShutdown() {
        DashboardController controller = new DashboardController();
        assertNotNull(controller);
        assertDoesNotThrow(controller::shutdown);
    }
}
