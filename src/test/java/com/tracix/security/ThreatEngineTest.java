package com.tracix.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ThreatEngineTest {

    private ThreatEngine engine;

    @BeforeEach
    void setUp() {
        engine = new ThreatEngine();
    }

    @Test
    @DisplayName("Empty engine returns empty list")
    void testEmpty() {
        assertTrue(engine.getActiveThreats().isEmpty());
    }

    @Test
    @DisplayName("Adding a threat makes it retrievable")
    void testAddThreat() {
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Port scan", null));
        List<Threat> threats = engine.getActiveThreats();
        assertEquals(1, threats.size());
        assertEquals(ThreatType.PORT_SCAN, threats.get(0).getType());
        assertEquals("10.0.0.1", threats.get(0).getSourceIp());
    }

    @Test
    @DisplayName("Duplicate threats from same IP/type are deduplicated")
    void testDedup() {
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Scan 1", null));
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Scan 2", null));
        assertEquals(1, engine.getActiveThreats().size());
    }

    @Test
    @DisplayName("Different threat types from same IP are separate")
    void testDifferentTypes() {
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Scan", null));
        engine.addThreat(new Threat(ThreatType.SYN_FLOOD, ThreatLevel.CRITICAL, "10.0.0.1", "Flood", null));
        assertEquals(2, engine.getActiveThreats().size());
    }

    @Test
    @DisplayName("Same type from different IPs are separate")
    void testDifferentIps() {
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "Scan 1", null));
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.2", "Scan 2", null));
        assertEquals(2, engine.getActiveThreats().size());
    }

    @Test
    @DisplayName("Threats are returned newest first")
    void testNewestFirst() {
        engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.1", "First", null));
        engine.addThreat(new Threat(ThreatType.SYN_FLOOD, ThreatLevel.CRITICAL, "10.0.0.2", "Second", null));
        List<Threat> threats = engine.getActiveThreats();
        assertEquals("Second", threats.get(0).getDescription());
        assertEquals("First", threats.get(1).getDescription());
    }

    @Test
    @DisplayName("Clear removes all threats")
    void testClear() {
        engine.addThreat(new Threat(ThreatType.ARP_SPOOF, ThreatLevel.CRITICAL, "10.0.0.1", "Spoof", null));
        engine.clear();
        assertTrue(engine.getActiveThreats().isEmpty());
    }

    @Test
    @DisplayName("Max 200 threats are retained")
    void testMaxThreats() {
        for (int i = 0; i < 250; i++) {
            // Each needs a unique IP to bypass dedup
            engine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0." + (i / 256) + "." + (i % 256), "Scan " + i, null));
        }
        assertTrue(engine.getActiveThreats().size() <= 200);
    }
}
