package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.TcpPacket;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class PortScanDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int PORT_THRESHOLD = 10; // 10 unique ports
    private static final long TIME_WINDOW_MS = 5000; // in 5 seconds

    // Key: "srcIp -> dstIp", Value: Tracker object
    private final Map<String, PortScanTracker> trackers = new ConcurrentHashMap<>();

    public PortScanDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
        if (tcp == null || tcp.getHeader() == null) return;

        // Only care about SYN packets (without ACK) for port scanning
        if (tcp.getHeader().getSyn() && !tcp.getHeader().getAck()) {
            String srcIp = packet.getSource();
            String dstIp = packet.getDestination();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();

            String key = srcIp + " -> " + dstIp;
            long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();

            PortScanTracker tracker = trackers.compute(key, (k, existing) -> {
                if (existing == null || now - existing.startTime > TIME_WINDOW_MS) {
                    return new PortScanTracker(now);
                }
                return existing;
            });

            synchronized (tracker) {
                tracker.ports.add(dstPort);

                if (tracker.ports.size() >= PORT_THRESHOLD && !tracker.alerted) {
                    tracker.alerted = true;
                    String correlationKey = "PORT_SCAN:" + srcIp + "->" + dstIp;
                    threatEngine.addThreat(new Threat(
                            ThreatType.PORT_SCAN,
                            ThreatLevel.HIGH,
                            srcIp,
                            "Port scan detected: " + srcIp + " scanned " + tracker.ports.size() + " ports on " + dstIp,
                            Threat.getDefaultRemediation(ThreatType.PORT_SCAN),
                            correlationKey,
                            packet
                    ));
                }
            }
        }

        // Expire old trackers at most once a second. Running this on every packet
        // once 500 pairs were tracked scanned (and allocated an entry for) every
        // tracker per packet, which dominated CPU and GC under heavy traffic.
        if (trackers.size() > 500) {
            long nowMillis = System.currentTimeMillis();
            if (nowMillis - lastCleanupMillis >= 1_000) {
                lastCleanupMillis = nowMillis;
                trackers.values().removeIf(tracker -> nowMillis - tracker.startTime > TIME_WINDOW_MS);
                // Hard bound: pairs that have only touched one port can't be a scan yet.
                if (trackers.size() > MAX_TRACKERS) {
                    trackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
                }
            }
        }
    }

    private static final int MAX_TRACKERS = 20_000;
    private long lastCleanupMillis;

    public void clear() {
        trackers.clear();
    }

    private static class PortScanTracker {
        long startTime;
        Set<Integer> ports = new HashSet<>();
        boolean alerted = false;

        PortScanTracker(long startTime) {
            this.startTime = startTime;
        }
    }
}
