package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class SessionManagerLifecycleTest {

    @Test
    void quietSessionTransitionsActiveToIdleToExpiredWithoutNewPackets() {
        AtomicLong nowMillis = new AtomicLong(1_700_000_000_000L);
        Clock mutableClock = new Clock() {
            @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(nowMillis.get()); }
            @Override public long millis() { return nowMillis.get(); }
        };

        DomainManager dm = new DomainManager();
        SessionManager sm = new SessionManager(dm, mutableClock);

        CapturedPacket pkt = new CapturedPacket(
                1, "12:00:00", "192.168.1.10", "50000", "93.184.216.34", "443",
                "HTTPS", "TLS", 120, null, Instant.ofEpochMilli(nowMillis.get())
        );
        sm.processPacket(pkt);

        List<Session> active = sm.getActiveSessions();
        assertEquals(1, active.size());
        assertEquals(SessionState.ACTIVE, active.get(0).getState());

        // Advance past 500ms cache + 15s idle threshold (e.g. +20s) with no new packets
        nowMillis.addAndGet(20_000L);
        List<Session> idle = sm.getActiveSessions();
        assertEquals(SessionState.IDLE, idle.get(0).getState());

        // Advance past 60s expiry threshold (e.g. +50s more = 70s total) with no new packets
        nowMillis.addAndGet(50_000L);
        List<Session> expired = sm.getActiveSessions();
        assertEquals(SessionState.EXPIRED, expired.get(0).getState());
    }
}
