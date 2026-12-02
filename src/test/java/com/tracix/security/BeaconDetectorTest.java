package com.tracix.security;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.detectors.BeaconDetector;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BeaconDetectorTest {

    private ThreatEngine threatEngine;
    private BeaconDetector beaconDetector;

    @BeforeEach
    void setUp() throws Exception {
        File tempFile = File.createTempFile("tracix-beacon-test-wl", ".json");
        tempFile.deleteOnExit();
        WhitelistManager whitelistManager = new WhitelistManager(tempFile);
        threatEngine = new ThreatEngine(whitelistManager);
        beaconDetector = new BeaconDetector(threatEngine);
    }

    @Test
    @DisplayName("Multicast IPv4 and IPv6 addresses are suppressed from beacon detection")
    void testMulticastSuppressed() {
        assertTrue(BeaconDetector.isMulticastOrBroadcast("224.0.0.1"));
        assertTrue(BeaconDetector.isMulticastOrBroadcast("224.0.0.251")); // mDNS
        assertTrue(BeaconDetector.isMulticastOrBroadcast("224.0.0.252")); // LLMNR
        assertTrue(BeaconDetector.isMulticastOrBroadcast("239.255.255.250")); // SSDP
        assertTrue(BeaconDetector.isMulticastOrBroadcast("255.255.255.255")); // Broadcast
        assertTrue(BeaconDetector.isMulticastOrBroadcast("192.168.1.255")); // Subnet broadcast
        assertTrue(BeaconDetector.isMulticastOrBroadcast("ff02::1")); // IPv6 All nodes
        assertTrue(BeaconDetector.isMulticastOrBroadcast("ff02::fb")); // IPv6 mDNS
        assertTrue(BeaconDetector.isMulticastOrBroadcast("fe80::1")); // IPv6 Link-Local
        assertTrue(BeaconDetector.isMulticastOrBroadcast("127.0.0.1")); // Loopback
        assertTrue(BeaconDetector.isMulticastOrBroadcast("::1")); // IPv6 Loopback

        assertFalse(BeaconDetector.isMulticastOrBroadcast("8.8.8.8"));
        assertFalse(BeaconDetector.isMulticastOrBroadcast("192.168.1.50"));
        assertFalse(BeaconDetector.isMulticastOrBroadcast("10.0.0.5"));
    }

    @Test
    @DisplayName("Multicast or discovery connections do not trigger BEACONING threats")
    void testMulticastConnectionDoesNotTriggerThreat() {
        long seventySecondsAgo = System.currentTimeMillis() - 75_000;
        // mDNS multicast connection alive > 60s
        Connection mdnsConn = new Connection("192.168.1.50", "224.0.0.251", "5353", "5353", "UDP", seventySecondsAgo);
        mdnsConn.addPacket("192.168.1.50", 100);

        CapturedPacket dummyPacket = new CapturedPacket(1, "12:00:00", "192.168.1.50", "5353", "224.0.0.251", "5353", "UDP", "mDNS", 100, null);

        // Process 50 packets to trigger beacon evaluation check
        for (int i = 0; i < 50; i++) {
            beaconDetector.processPacket(dummyPacket, List.of(mdnsConn));
        }

        assertTrue(threatEngine.getActiveThreats().isEmpty(), "Multicast/discovery traffic should not trigger beaconing threat");
    }

    @Test
    @DisplayName("Legitimate unicast low-bandwidth connection triggers BEACONING threat")
    void testUnicastBeaconingTriggersThreat() {
        long seventySecondsAgo = System.currentTimeMillis() - 75_000;
        Connection c2Conn = new Connection("192.168.1.50", "185.220.101.5", "49152", "443", "TCP", seventySecondsAgo);
        c2Conn.addPacket("192.168.1.50", 150);

        CapturedPacket dummyPacket = new CapturedPacket(1, "12:00:00", "192.168.1.50", "49152", "185.220.101.5", "443", "TCP", "ACK", 100, null);

        for (int i = 0; i < 50; i++) {
            beaconDetector.processPacket(dummyPacket, List.of(c2Conn));
        }

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size(), "Unicast low-rate persistent connection should trigger beaconing threat");
        assertEquals(ThreatType.BEACONING, threats.get(0).getType());
        assertEquals("192.168.1.50", threats.get(0).getSourceIp());
    }

    @Test
    @DisplayName("BeaconDetector clear resets alerted connections and state")
    void testClearResetsState() {
        long seventySecondsAgo = System.currentTimeMillis() - 75_000;
        Connection c2Conn = new Connection("192.168.1.50", "185.220.101.5", "49152", "443", "TCP", seventySecondsAgo);
        c2Conn.addPacket("192.168.1.50", 150);

        CapturedPacket dummyPacket = new CapturedPacket(1, "12:00:00", "192.168.1.50", "49152", "185.220.101.5", "443", "TCP", "ACK", 100, null);

        for (int i = 0; i < 50; i++) {
            beaconDetector.processPacket(dummyPacket, List.of(c2Conn));
        }
        assertEquals(1, threatEngine.getActiveThreats().size());

        // Clear threatEngine and detector
        threatEngine.clear();
        beaconDetector.clear();
        assertTrue(threatEngine.getActiveThreats().isEmpty());

        // Process again — should alert again after clear
        for (int i = 0; i < 50; i++) {
            beaconDetector.processPacket(dummyPacket, List.of(c2Conn));
        }
        assertEquals(1, threatEngine.getActiveThreats().size());
    }

    @Test
    @DisplayName("SecurityService clear resets all security detectors and threat engine")
    void testSecurityServiceClear() {
        SecurityService securityService = new SecurityService(threatEngine);
        long seventySecondsAgo = System.currentTimeMillis() - 75_000;
        Connection c2Conn = new Connection("192.168.1.50", "185.220.101.5", "49152", "443", "TCP", seventySecondsAgo);
        c2Conn.addPacket("192.168.1.50", 150);

        CapturedPacket dummyPacket = new CapturedPacket(1, "12:00:00", "192.168.1.50", "49152", "185.220.101.5", "443", "TCP", "ACK", 100, null);

        for (int i = 0; i < 50; i++) {
            securityService.processPacket(dummyPacket, List.of(c2Conn));
        }
        assertFalse(securityService.getActiveThreats().isEmpty());

        securityService.clear();
        assertEquals(0, securityService.getTotalProcessedPackets());
        assertTrue(securityService.getActiveThreats().isEmpty());
    }
}
