package com.tracix.security;

import com.tracix.analytics.Connection;
import com.tracix.security.detectors.DataExfiltrationDetector;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DataExfiltrationDetectorTest {

    private static Connection connection(String src, String dst, long uploadBytes) {
        Connection conn = new Connection(src, dst, "50000", "443", "TCP");
        long remaining = uploadBytes;
        while (remaining > 0) {
            int chunk = (int) Math.min(remaining, 10_000_000);
            conn.addPacket(src, chunk); // bytes sent by the connection's source count as upload
            remaining -= chunk;
        }
        assertEquals(uploadBytes, conn.getUploadBytes());
        return conn;
    }

    @Test
    void flagsLocalHostUploadingMoreThanThreshold() {
        ThreatEngine engine = new ThreatEngine();
        DataExfiltrationDetector detector = new DataExfiltrationDetector(engine);

        detector.processPacket(null, List.of(connection("192.168.1.20", "34.1.2.3", 150_000_000L)));

        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getType() == ThreatType.DATA_EXFILTRATION));
    }

    @Test
    void ignoresSmallUploadsAndRemoteSources() {
        ThreatEngine engine = new ThreatEngine();
        DataExfiltrationDetector detector = new DataExfiltrationDetector(engine);

        detector.processPacket(null, List.of(
                connection("192.168.1.20", "34.1.2.3", 5_000_000L),
                connection("34.1.2.3", "192.168.1.20", 500_000_000L)));

        assertTrue(engine.getActiveThreats().stream().noneMatch(t -> t.getType() == ThreatType.DATA_EXFILTRATION));
    }

    @Test
    void largeConnectionTableStaysFast() {
        ThreatEngine engine = new ThreatEngine();
        DataExfiltrationDetector detector = new DataExfiltrationDetector(engine);
        List<Connection> conns = new ArrayList<>();
        for (int i = 0; i < 10_000; i++) {
            conns.add(connection("192.168.1." + (i % 250), "34.0." + (i / 250) + "." + (i % 250), 1_000));
        }

        long start = System.nanoTime();
        for (int i = 0; i < 100_000; i++) {
            detector.processPacket(null, conns);
        }
        long ms = (System.nanoTime() - start) / 1_000_000;

        assertTrue(ms < 2_000, "100k packets over 10k connections took " + ms + " ms");
    }
}
