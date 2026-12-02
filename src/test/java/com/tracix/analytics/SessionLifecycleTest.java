package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SessionLifecycleTest {

    @Test
    @DisplayName("Verify full session lifecycle transitions: NEW -> ACTIVE -> IDLE -> EXPIRED -> CLOSED")
    void testSessionLifecycleTransitions() {
        Session session = new Session("example.com");
        session.setHostIp("192.168.1.50");

        // 1. Initial state is NEW
        assertEquals(SessionState.NEW, session.getState());
        assertEquals("example.com", session.getDomain());
        assertEquals("192.168.1.50", session.getHostIp());
        assertEquals(0, session.getTotalBytes());

        // 2. Adding traffic transitions to ACTIVE
        session.addUpload(500);
        assertEquals(SessionState.ACTIVE, session.getState());
        assertEquals(500, session.getUploadBytes());
        assertEquals(1, session.getPacketCount());

        session.addDownload(1500);
        assertEquals(SessionState.ACTIVE, session.getState());
        assertEquals(2000, session.getTotalBytes());
        assertEquals(2, session.getPacketCount());

        long lastSeen = session.getLastSeen();

        // 3. Evaluation within 15 seconds remains ACTIVE
        session.evaluateLifecycle(lastSeen + 5_000);
        assertEquals(SessionState.ACTIVE, session.getState());

        // 4. Evaluation after 16 seconds (between 15s and 60s) becomes IDLE
        session.evaluateLifecycle(lastSeen + 20_000);
        assertEquals(SessionState.IDLE, session.getState());

        // 5. New traffic wakes session back to ACTIVE
        session.addDownload(200);
        assertEquals(SessionState.ACTIVE, session.getState());

        // 6. Evaluation after 61 seconds of inactivity becomes EXPIRED
        long newLastSeen = session.getLastSeen();
        session.evaluateLifecycle(newLastSeen + 65_000);
        assertEquals(SessionState.EXPIRED, session.getState());

        // 7. Explicit close transitions to CLOSED and remains CLOSED
        session.close();
        assertEquals(SessionState.CLOSED, session.getState());

        // CLOSED session does not reopen upon evaluateLifecycle
        session.evaluateLifecycle(System.currentTimeMillis() + 100_000);
        assertEquals(SessionState.CLOSED, session.getState());
    }

    @Test
    @DisplayName("Verify SessionManager handles multiple sessions and lifecycle updates")
    void testSessionManagerMultipleSessions() {
        DomainManager domainManager = new DomainManager();
        domainManager.addResolution("142.250.190.46", "google.com");
        domainManager.addResolution("140.82.121.4", "github.com");

        SessionManager manager = new SessionManager(domainManager);
        assertEquals(0, manager.getActiveSessions().size());

        CapturedPacket pkt1 = new CapturedPacket(1, "12:00:00", "192.168.1.10", "54321", "142.250.190.46", "443", "HTTPS", "TLS Handshake", 500, null);
        CapturedPacket pkt2 = new CapturedPacket(2, "12:00:01", "192.168.1.10", "54322", "140.82.121.4", "443", "HTTPS", "TLS Handshake", 800, null);

        manager.processPacket(pkt1);
        manager.processPacket(pkt2);

        var sessions = manager.getActiveSessions();
        assertEquals(2, sessions.size());

        manager.clear();
        assertEquals(0, manager.getActiveSessions().size());
    }
}
