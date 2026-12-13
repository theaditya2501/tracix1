package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class DataExfiltrationDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ALERTED_CONNECTIONS = 500;
    private final Set<String> alertedConnections = new LinkedHashSet<>();
    private static final long EXFIL_THRESHOLD = 100_000_000; // 100 MB

    // Upload totals grow slowly relative to packet rate, so sweeping the
    // connection table a few times per second detects a 100 MB transfer just as
    // well as sweeping per packet, without O(packets x connections) work.
    static final long SWEEP_INTERVAL_NANOS = 500_000_000L;
    private static final long SWEEP_INTERVAL_MS = 500L;
    private long latestPacketTimeMillis = 0L;
    private long lastSweepMillis = Long.MIN_VALUE;

    public DataExfiltrationDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (activeConnections == null || activeConnections.isEmpty()) return;

        long now = (packet != null && packet.getTimestamp() != null)
                ? packet.getTimestamp().toEpochMilli()
                : System.currentTimeMillis();
        if (now > latestPacketTimeMillis) latestPacketTimeMillis = now;
        if (lastSweepMillis != Long.MIN_VALUE && latestPacketTimeMillis - lastSweepMillis < SWEEP_INTERVAL_MS) return;
        lastSweepMillis = latestPacketTimeMillis;

        for (Connection conn : activeConnections) {
            // Cheap byte-count check first; the address check only runs for the
            // rare connection that has actually uploaded more than the threshold.
            if (conn.getUploadBytes() > EXFIL_THRESHOLD && isLocalIp(conn.getSourceIp())) {
                String key = conn.getSourceIp() + "->" + conn.getDestinationIp();
                synchronized (alertedConnections) {
                    if (!alertedConnections.contains(key)) {
                        enforceCapacity();
                        alertedConnections.add(key);

                        String correlationKey = "DATA_EXFIL:" + key;
                        threatEngine.addThreat(new Threat(
                                ThreatType.DATA_EXFILTRATION,
                                ThreatLevel.HIGH,
                                conn.getSourceIp(),
                                "Potential Data Exfiltration: " + conn.getSourceIp() + " uploaded " +
                                        (conn.getUploadBytes() / 1_000_000) + " MB to " + conn.getDestinationIp(),
                                Threat.getDefaultRemediation(ThreatType.DATA_EXFILTRATION),
                                correlationKey,
                                packet
                        ));
                    }
                }
            }
        }
    }

    private void enforceCapacity() {
        if (alertedConnections.size() >= MAX_ALERTED_CONNECTIONS) {
            int toRemove = 50;
            Iterator<String> it = alertedConnections.iterator();
            while (it.hasNext() && toRemove > 0) {
                it.next();
                it.remove();
                toRemove--;
            }
        }
    }

    private boolean isLocalIp(String ip) {
        return com.tracix.utils.NetworkUtils.isLocalIp(ip);
    }

    public void clear() {
        synchronized (alertedConnections) {
            alertedConnections.clear();
        }
        latestPacketTimeMillis = 0L;
        lastSweepMillis = Long.MIN_VALUE;
    }
}