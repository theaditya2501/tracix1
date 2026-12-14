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
    private static final int NETWORK_SWEEP_THRESHOLD = 15; // 15 local hosts on one port in 1 min
    private static final long NETWORK_SWEEP_WINDOW_MS = 60_000; // 1 minute
    private static final int STEALTH_PROBE_THRESHOLD = 3; // 3 Xmas/NULL/FIN probes

    // Key: "srcIp -> dstIp", Value: Tracker object
    private final Map<String, PortScanTracker> trackers = new ConcurrentHashMap<>();
    // Key: "srcIp:dstPort" (network sweep: distinct target hosts on one port)
    private final Map<String, HostSweepTracker> sweepTrackers = new ConcurrentHashMap<>();
    // Key: "srcIp -> dstIp" (stealth Xmas/NULL/FIN probe count)
    private final Map<String, StealthTracker> stealthTrackers = new ConcurrentHashMap<>();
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
                // Ignore common stateless discovery / DNS / NetBIOS name-lookup traffic
                boolean isNetBiosLookup = (srcPort == 137 && dp == 137) || (srcPort == 138 && dp == 138);
                if (!isNetBiosLookup
                        && dp != 53 && dp != 67 && dp != 68 && dp != 123 && dp != 1900 && dp != 5353 && dp != 5355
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

            // 2. Network sweep (one port across >= 15 local unicast hosts within 1 minute)
            if (dstIp != null && com.tracix.utils.NetworkUtils.isLocalIp(dstIp)
                    && !BeaconDetector.isMulticastOrBroadcast(dstIp)) {
                recordNetworkSweep(srcIp, dstIp, dstPort, probeType, now, packet);
            }

            // 3. Stealth probes (Xmas / NULL / bare FIN: >= 3 probes to one host)
            if ("TCP Xmas".equals(probeType) || "TCP NULL".equals(probeType) || "TCP FIN".equals(probeType)) {
                recordStealthProbe(srcIp, dstIp, probeType, now, packet);
            }

            // 4. Slow scan (src -> dst, 10m)
            recordProbe(slowTrackers, srcIp + " -> " + dstIp, dstPort, now, SLOW_SCAN_WINDOW_MS, SLOW_SCAN_THRESHOLD,
                    "PORT_SCAN_SLOW:" + srcIp + "->" + dstIp,
                    "Slow port scan detected: " + srcIp + " probed %d ports on " + dstIp + " over 10m", packet, srcIp);
        }

        // Expire old trackers at most once a second in packet-time.
        long nowMillis = latestPacketTime > 0 ? latestPacketTime : System.currentTimeMillis();
        if ((trackers.size() > 500 || sweepTrackers.size() > 500 || stealthTrackers.size() > 500 || slowTrackers.size() > 500)
                && nowMillis - lastCleanupMillis >= 1_000) {
            lastCleanupMillis = nowMillis;
            trackers.values().removeIf(tracker -> nowMillis - tracker.startTime > TIME_WINDOW_MS);
            sweepTrackers.values().removeIf(tracker -> nowMillis - tracker.startTime > NETWORK_SWEEP_WINDOW_MS);
            stealthTrackers.values().removeIf(tracker -> nowMillis - tracker.startTime > NETWORK_SWEEP_WINDOW_MS);
            slowTrackers.values().removeIf(tracker -> nowMillis - tracker.startTime > SLOW_SCAN_WINDOW_MS);
            if (trackers.size() > MAX_TRACKERS) {
                trackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
            }
            if (sweepTrackers.size() > MAX_TRACKERS) {
                sweepTrackers.values().removeIf(tracker -> tracker.hosts.size() <= 1 && !tracker.alerted);
            }
            if (slowTrackers.size() > MAX_TRACKERS) {
                slowTrackers.values().removeIf(tracker -> tracker.ports.size() <= 1 && !tracker.alerted);
            }
        }
    }

    private void recordNetworkSweep(String srcIp, String dstIp, int dstPort, String probeType, long now, CapturedPacket packet) {
        String key = srcIp + ":" + dstPort;
        HostSweepTracker tracker = sweepTrackers.compute(key, (k, existing) -> {
            if (existing == null || now - existing.startTime > NETWORK_SWEEP_WINDOW_MS) {
                return new HostSweepTracker(now);
            }
            return existing;
        });
        synchronized (tracker) {
            tracker.hosts.add(dstIp);
            if (tracker.hosts.size() >= NETWORK_SWEEP_THRESHOLD && !tracker.alerted) {
                tracker.alerted = true;
                threatEngine.addThreat(new Threat(
                        ThreatType.PORT_SCAN,
                        ThreatLevel.HIGH,
                        srcIp,
                        String.format("Network Sweep detected: %s probed port %d across %d local hosts (%s)",
                                srcIp, dstPort, tracker.hosts.size(), probeType),
                        Threat.getDefaultRemediation(ThreatType.PORT_SCAN),
                        "PORT_SCAN_SWEEP:" + srcIp + ":" + dstPort,
                        packet
                ));
            }
        }
    }

    private void recordStealthProbe(String srcIp, String dstIp, String probeType, long now, CapturedPacket packet) {
        String key = srcIp + " -> " + dstIp;
        StealthTracker tracker = stealthTrackers.compute(key, (k, existing) -> {
            if (existing == null || now - existing.startTime > NETWORK_SWEEP_WINDOW_MS) {
                return new StealthTracker(now);
            }
            return existing;
        });
        synchronized (tracker) {
            tracker.count++;
            if (tracker.count >= STEALTH_PROBE_THRESHOLD && !tracker.alerted) {
                tracker.alerted = true;
                threatEngine.addThreat(new Threat(
                        ThreatType.PORT_SCAN,
                        ThreatLevel.HIGH,
                        srcIp,
                        String.format("Stealth Port Scan detected: %s sent %d %s probes to %s",
                                srcIp, tracker.count, probeType, dstIp),
                        Threat.getDefaultRemediation(ThreatType.PORT_SCAN),
                        "PORT_SCAN_STEALTH:" + srcIp + "->" + dstIp,
                        packet
                ));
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
        sweepTrackers.clear();
        stealthTrackers.clear();
        slowTrackers.clear();
        latestPacketTime = 0L;
        lastCleanupMillis = 0L;
    }

    private static class HostSweepTracker {
        long startTime;
        Set<String> hosts = new HashSet<>();
        boolean alerted = false;

        HostSweepTracker(long startTime) {
            this.startTime = startTime;
        }
    }

    private static class StealthTracker {
        long startTime;
        int count = 0;
        boolean alerted = false;

        StealthTracker(long startTime) {
            this.startTime = startTime;
        }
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
