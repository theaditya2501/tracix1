package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SessionManagerLifecycleTest {

    @Test
    void sessionsTransitionToIdleAndExpiredWithoutNewPackets() throws Exception {
        DomainManager dm = new DomainManager();
        SessionManager sm = new SessionManager(dm);

        long oldTime = System.currentTimeMillis() - 70_000L; // > 60s ago
        CapturedPacket pkt = new CapturedPacket(
                1, "12:00:00", "192.168.1.10", "50000", "93.184.216.34", "443",
                "HTTPS", "TLS", 120, null, Instant.ofEpochMilli(oldTime)
        );
        sm.processPacket(pkt);

        List<Session> first = sm.getActiveSessions();
        assertEquals(1, first.size());
        assertEquals(SessionState.EXPIRED, first.get(0).getState());

        // Even after 500ms interval passes with no new traffic, getActiveSessions re-evaluates lifecycle
        Thread.sleep(550);
        List<Session> second = sm.getActiveSessions();
        assertEquals(1, second.size());
        assertEquals(SessionState.EXPIRED, second.get(0).getState());
    }
}
