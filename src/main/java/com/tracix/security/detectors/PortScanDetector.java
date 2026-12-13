package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class PortScanDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int PORT_THRESHOLD = 10; // 10 unique ports in 5s
    private static final long TIME_WINDOW_MS = 5000; // 5 seconds
    private static final int SLOW_SCAN_THRESHOLD = 25; // 25 unique ports in 10 min
    private static final long SLOW_SCAN_WINDOW_MS = 600_000; // 10 minutes

    // Key: "srcIp -> dstIp", Value: Tracker object
    private final Map<String, PortScanTracker> trackers = new ConcurrentHashMap<>();
    // Key: "srcIp" (horizontal sweep across all targets)
    private final Map<String, PortScanTracker> horizontalTrackers = new ConcurrentHashMap<>();
    // Key: "srcIp -> dstIp" (slow-scan 10-minute window)
    private final Map<String, PortScanTracker> slowTrackers = new ConcurrentHashMap<>();
    private volatile long latestPacketTime = 0L;

    public PortScanDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        int dstPort = -1;
        String probeType = null;

        TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
        if (tcp != null && tcp.getHeader() != null) {
            TcpPacket.TcpHeader h = tcp.getHeader();
            boolean syn = h.getSyn();
            boolean ack = h.getAck();
            boolean fin = h.getFin();
            boolean psh = h.getPsh();
            boolean urg = h.getUrg();
            boolean rst = h.getRst();

            if (syn && !ack) {
                probeType = "TCP SYN";
            } else if (fin && psh && urg && !syn && !ack && !rst) {
                probeType = "TCP Xmas";
            } else if (fin && !syn && !ack && !psh && !urg && !rst) {
                probeType = "TCP FIN";
            } else if (!syn && !ack && !fin && !psh && !urg && !rst) {
                probeType = "TCP NULL";
            }
            if (probeType != null) {
                dstPort = h.getDstPort().valueAsInt();
            }
        } else {
            UdpPacket udp = packet.getRawPacket().get(UdpPacket.class);
            if (udp != null && udp.getHeader() != null) {
                int srcPort = udp.getHeader().getSrcPort().valueAsInt();
                int dp = udp.getHeader().getDstPort().valueAsInt();
                // Ignore common stateless discovery / DNS traffic
                if (dp != 53 && dp != 67 && dp != 68 && dp != 123 && dp != 1900 && dp != 5353 && dp != 5355
                        && srcPort != 53 && srcPort != 5353) {
                    probeType = "UDP";
                    dstPort = dp;
                }
            }
        }

        if (probeType != null && dstPort >= 0) {
            String srcIp = packet.getSource();
            String dstIp = packet.getDestination();
            long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();
            if (now > latestPacketTime) latestPacketTime = now;

            // 1. Fast vertical scan (src -> dst, 5s)
            recordProbe(trackers, srcIp + " -> " + dstIp, dstPort, now, TIME_WINDOW_MS, PORT_THRESHOLD,
                    "PORT_SCAN:" + srcIp + "->" + dstIp,
                    srcIp + " scanned %d ports on " + dstIp + " (" + probeType + ")", packet, srcIp);

            // 2. Horizontal sweep across targets (src -> *, 5s)
            recordProbe(horizontalTrackers, srcIp, dstPort, now, TIME_WINDOW_MS, PORT_THRESHOLD,
                    "PORT_SCAN_SWEEP:" + srcIp,
                    srcIp + " performed horizontal " + probeType + " sweep across %d ports", packet, srcIp);

            // 3. Slow scan (src -> dst, 10m)
            recordProbe(slowTrackers, srcIp + " -> " + dstIp, dstPort, now, SLOW_SCAN_WINDOW_MS, SLOW_SCAN_THRESHOLD,
                    "PORT_SCAN_SLOW:" + srcIp + "->" + dstIp,
                    "Slow port scan detected: " + srcIp + " probed %d ports on " + dstIp + " over 10m", packet, srcIp);
        }

        // Expire old trackers at most once a second in packet-time.
        long nowMillis = latestPacketTime > 0 ? latestPacketTime : System.currentTimeMillis();
        if ((trackers.size() > 500 || horizontalTrackers.size() > 500 || slowTrackers.size() > 500)
                && nowMillis - lastCleanupMillis >= 1_000) {
            lastCleanupMillis = nowMillis;
            trackers.values().removeIf(tracker -> nowMillis - tracker.startTime > TIME_WINDOW_MS);
            horizontalTrackers.values().removeIf(tracker -> nowMillis - tracker.startTime > TIME_WINDOW_MS);
            slowTrackers.values().removeIf(tracker -> nowMillis - tracker.startTime > SLOW_SCAN_WINDOW_MS);
            if (trackers.size() > MAX_TRACKERS) {
                trackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
            }
            if (horizontalTrackers.size() > MAX_TRACKERS) {
                horizontalTrackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
            }
            if (slowTrackers.size() > MAX_TRACKERS) {
                slowTrackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
            }
        }
    }

    private void recordProbe(Map<String, PortScanTracker> map, String key, int dstPort,
                             long now, long windowMs, int threshold,
                             String correlationKey, String msgFormat,
                             CapturedPacket packet, String srcIp) {
        PortScanTracker tracker = map.compute(key, (k, existing) -> {
            if (existing == null || now - existing.startTime > windowMs) {
                return new PortScanTracker(now);
            }
            return existing;
        });

        synchronized (tracker) {
            tracker.ports.add(dstPort);
            if (tracker.ports.size() >= threshold && !tracker.alerted) {
                tracker.alerted = true;
                threatEngine.addThreat(new Threat(
                        ThreatType.PORT_SCAN,
                        ThreatLevel.HIGH,
                        srcIp,
                        String.format(msgFormat, tracker.ports.size()),
                        Threat.getDefaultRemediation(ThreatType.PORT_SCAN),
                        correlationKey,
                        packet
                ));
            }
        }
    }

    private static final int MAX_TRACKERS = 20_000;
    private long lastCleanupMillis;

    public void clear() {
        trackers.clear();
        horizontalTrackers.clear();
        slowTrackers.clear();
        latestPacketTime = 0L;
        lastCleanupMillis = 0L;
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
