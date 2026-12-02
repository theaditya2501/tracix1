package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ConnectionManagerTest {

    private ConnectionManager manager;

    @BeforeEach
    void setUp() {
        manager = new ConnectionManager();
    }

    @Test
    @DisplayName("Empty manager returns empty list")
    void testEmptyConnections() {
        assertTrue(manager.getActiveConnections().isEmpty());
    }

    @Test
    @DisplayName("Processing a packet creates a connection")
    void testSinglePacket() {
        CapturedPacket pkt = new CapturedPacket(1, "12:00:00",
                "192.168.1.1", "5000",
                "8.8.8.8", "443",
                "TCP", "SYN", 64, null);
        manager.processPacket(pkt);

        List<Connection> connections = manager.getActiveConnections();
        assertEquals(1, connections.size());
    }

    @Test
    @DisplayName("Same source-dest pair produces one connection")
    void testDuplicateConnection() {
        CapturedPacket pkt1 = new CapturedPacket(1, "12:00:00",
                "192.168.1.1", "5000", "8.8.8.8", "443", "TCP", "SYN", 64, null);
        CapturedPacket pkt2 = new CapturedPacket(2, "12:00:01",
                "192.168.1.1", "5000", "8.8.8.8", "443", "TCP", "ACK", 64, null);
        manager.processPacket(pkt1);
        manager.processPacket(pkt2);

        assertEquals(1, manager.getActiveConnections().size());
    }

    @Test
    @DisplayName("Reverse direction packets are same connection")
    void testReverseDirection() {
        CapturedPacket pkt1 = new CapturedPacket(1, "12:00:00",
                "192.168.1.1", "5000", "8.8.8.8", "443", "TCP", "", 64, null);
        CapturedPacket pkt2 = new CapturedPacket(2, "12:00:01",
                "8.8.8.8", "443", "192.168.1.1", "5000", "TCP", "", 128, null);
        manager.processPacket(pkt1);
        manager.processPacket(pkt2);

        assertEquals(1, manager.getActiveConnections().size());
    }

    @Test
    @DisplayName("Null packet is safely ignored")
    void testNullPacket() {
        manager.processPacket(null);
        assertTrue(manager.getActiveConnections().isEmpty());
    }

    @Test
    @DisplayName("Clear removes all connections")
    void testClear() {
        CapturedPacket pkt = new CapturedPacket(1, "12:00:00",
                "10.0.0.1", "80", "10.0.0.2", "12345", "TCP", "", 100, null);
        manager.processPacket(pkt);
        assertFalse(manager.getActiveConnections().isEmpty());

        manager.clear();
        assertTrue(manager.getActiveConnections().isEmpty());
    }

    @Test
    @DisplayName("getActiveConnections returns a defensive copy")
    void testDefensiveCopy() {
        CapturedPacket pkt = new CapturedPacket(1, "12:00:00",
                "10.0.0.1", "80", "10.0.0.2", "12345", "TCP", "", 100, null);
        manager.processPacket(pkt);

        List<Connection> list1 = manager.getActiveConnections();
        List<Connection> list2 = manager.getActiveConnections();
        assertNotSame(list1, list2);
    }
}
