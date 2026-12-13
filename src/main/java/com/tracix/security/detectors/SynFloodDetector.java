package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.TcpPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

public class SynFloodDetector implements RuleEngine {
    private static final Logger logger = LoggerFactory.getLogger(SynFloodDetector.class);

    private final ThreatEngine threatEngine;
    private static final int SINGLE_SOURCE_THRESHOLD = 35; // 35 SYNs from one IP
    private static final int DISTRIBUTED_THRESHOLD = 75;   // 75 aggregate SYNs from multiple IPs
    private static final int MIN_DISTRIBUTED_SOURCES = 3;   // At least 3 distinct IPs
    private static final long TIME_WINDOW_MS = 2000;       // in 2 seconds

    // Key: srcIp -> dstIp:dstPort (Item 1: Single-source tracking)
    private final Map<String, SingleSourceTracker> singleTrackers = new ConcurrentHashMap<>();

    // Key: dstIp:dstPort (Item 1: Distributed flood tracking)
    private final Map<String, DistributedTracker> victimTrackers = new ConcurrentHashMap<>();

    public SynFloodDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
        if (tcp == null || tcp.getHeader() == null) return;

        // True SYN without ACK
        if (tcp.getHeader().getSyn() && !tcp.getHeader().getAck()) {
            String srcIp = packet.getSource();
            String dstIp = packet.getDestination();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();
            long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();
            if (now > latestPacketTime) latestPacketTime = now;

            // 1. Single-Source SYN Flood Check
            String singleKey = srcIp + "->" + dstIp + ":" + dstPort;
            SingleSourceTracker singleTracker = singleTrackers.compute(singleKey, (k, existing) -> {
                if (existing == null || now - existing.startTime > TIME_WINDOW_MS) {
                    return new SingleSourceTracker(now);
                }
                return existing;
            });
            synchronized (singleTracker) {
                singleTracker.count++;

                if (singleTracker.count >= SINGLE_SOURCE_THRESHOLD && !singleTracker.alerted) {
                    singleTracker.alerted = true;
                    String correlationKey = "SYN_FLOOD_SINGLE:" + srcIp + "->" + dstIp + ":" + dstPort;
                    threatEngine.addThreat(new Threat(
                            ThreatType.SYN_FLOOD,
                            ThreatLevel.CRITICAL,
                            srcIp,
                            String.format("Single-Source SYN Flood: %d SYN packets sent from %s to %s:%d in %.1fs",
                                    singleTracker.count, srcIp, dstIp, dstPort, TIME_WINDOW_MS / 1000.0),
                            "Enable TCP SYN Cookies on target host, block offending source IP at edge firewall.",
                            correlationKey,
                            packet
                    ));
                }
            }

            // 2. Distributed SYN Flood Check (Track all incoming SYNs to victim:port)
            String victimKey = dstIp + ":" + dstPort;
            DistributedTracker distTracker = victimTrackers.compute(victimKey, (k, existing) -> {
                if (existing == null || now - existing.startTime > TIME_WINDOW_MS) {
                    return new DistributedTracker(now);
                }
                return existing;
            });

            synchronized (distTracker) {
                distTracker.recordSyn(srcIp);

                if (distTracker.totalCount >= DISTRIBUTED_THRESHOLD &&
                        distTracker.sourceCounts.size() >= MIN_DISTRIBUTED_SOURCES &&
                        !distTracker.alerted) {
                    distTracker.alerted = true;

                    // Identify top source IPs rather than falsely blaming the single current packet's IP
                    String topSources = distTracker.sourceCounts.entrySet().stream()
                            .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                            .limit(4)
                            .map(e -> e.getKey() + " (" + e.getValue() + " SYNs)")
                            .collect(Collectors.joining(", "));

                    String correlationKey = "SYN_FLOOD_DISTRIBUTED:" + victimKey;
                    threatEngine.addThreat(new Threat(
                            ThreatType.SYN_FLOOD,
                            ThreatLevel.CRITICAL,
                            "Distributed (" + distTracker.sourceCounts.size() + " Sources)",
                            String.format("Distributed SYN Flood: %d SYNs directed at victim %s from %d distinct IPs in %.1fs. Top sources: %s",
                                    distTracker.totalCount, victimKey, distTracker.sourceCounts.size(), TIME_WINDOW_MS / 1000.0, topSources),
                            "Activate upstream DDoS scrubbing, deploy SYN proxy, and rate-limit TCP handshakes to port " + dstPort + ".",
                            correlationKey,
                            packet
                    ));
                }
            }
        }

        // Expire old trackers. This used to run on every packet once more than
        // 500 were tracked, scanning them all even when none had expired yet,
        // which made per-packet cost grow with the number of active sources.
        long nowMillis = latestPacketTime > 0 ? latestPacketTime : System.currentTimeMillis();
        if ((singleTrackers.size() > 500 || victimTrackers.size() > 500)
                && nowMillis - lastCleanupMillis >= CLEANUP_INTERVAL_MS) {
            lastCleanupMillis = nowMillis;
            singleTrackers.values().removeIf(t -> nowMillis - t.startTime > TIME_WINDOW_MS * 2);
            victimTrackers.values().removeIf(t -> nowMillis - t.startTime > TIME_WINDOW_MS * 2);
            // Hard memory bound under a spoofed-source flood: drop one-off sources,
            // which can't reach the single-source threshold anyway.
            if (singleTrackers.size() > MAX_TRACKERS) {
                singleTrackers.values().removeIf(t -> t.count <= 1 && !t.alerted);
            }
            if (victimTrackers.size() > MAX_TRACKERS) {
                victimTrackers.values().removeIf(t -> t.totalCount <= 1 && !t.alerted);
            }
        }
    }

    private static final long CLEANUP_INTERVAL_MS = 1_000;
    private static final int MAX_TRACKERS = 20_000;
    private long lastCleanupMillis;
    private volatile long latestPacketTime = 0L;

    public void clear() {
        singleTrackers.clear();
        victimTrackers.clear();
        latestPacketTime = 0L;
        lastCleanupMillis = 0L;
    }

    private static class SingleSourceTracker {
        final long startTime;
        int count = 0;
        boolean alerted = false;

        SingleSourceTracker(long startTime) {
            this.startTime = startTime;
        }
    }

    private static class DistributedTracker {
        final long startTime;
        int totalCount = 0;
        final Map<String, Integer> sourceCounts = new HashMap<>();
        boolean alerted = false;

        DistributedTracker(long startTime) {
            this.startTime = startTime;
        }

        void recordSyn(String srcIp) {
            totalCount++;
            sourceCounts.merge(srcIp, 1, Integer::sum);
        }
    }
}
