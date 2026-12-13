package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;

import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class BeaconDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ALERTED_CONNECTIONS = 500;
    private static final int MAX_FLOW_TIMINGS = 1000;
    private final Set<String> alertedConnections = new LinkedHashSet<>();
    private final Map<String, FlowTiming> flowTimings = Collections.synchronizedMap(
            new LinkedHashMap<>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, FlowTiming> eldest) {
                    return size() > MAX_FLOW_TIMINGS;
                }
            });

    static final long SWEEP_INTERVAL_NANOS = 2_000_000_000L;
    private static final long SWEEP_INTERVAL_MS = 2_000L;
    private long latestPacketTimeMillis = 0L;
    private long lastSweepMillis = Long.MIN_VALUE;

    public BeaconDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        long pktTime = (packet != null && packet.getTimestamp() != null)
                ? packet.getTimestamp().toEpochMilli()
                : System.currentTimeMillis();
        if (pktTime > latestPacketTimeMillis) {
            latestPacketTimeMillis = pktTime;
        }

        // Per-pair inter-arrival regularity check (last 10 gaps, CV < 0.2 over >= 6 intervals)
        if (packet != null && packet.getSource() != null && packet.getDestination() != null
                && !isMulticastOrBroadcast(packet.getDestination())
                && !isMulticastOrBroadcast(packet.getSource())
                && !isDiscoveryPort(packet.getDestinationPort())
                && !isDiscoveryPort(packet.getSourcePort())) {
            String flowKey = packet.getSource() + "->" + packet.getDestination();
            FlowTiming timing = flowTimings.computeIfAbsent(flowKey, k -> new FlowTiming());
            boolean regularBeacon = timing.record(pktTime);
            if (regularBeacon) {
                emitBeaconAlert(packet.getSource(), packet.getDestination(),
                        "Periodic C2 Beaconing: " + packet.getSource() + " communicating with " + packet.getDestination() + " at highly regular intervals",
                        packet);
            }
        }

        if (activeConnections == null || activeConnections.isEmpty()) return;

        long now = latestPacketTimeMillis > 0 ? latestPacketTimeMillis : pktTime;
        if (lastSweepMillis != Long.MIN_VALUE && now - lastSweepMillis < SWEEP_INTERVAL_MS) return;
        lastSweepMillis = now;

        for (Connection conn : activeConnections) {
            // Cheap numeric test first: long-lived, few packets, low bandwidth.
            if (conn.getDurationSeconds() <= 60 || conn.getPacketCount() >= 20 || conn.getTotalBytes() >= 5000) continue;

            String dstIp = conn.getDestinationIp();
            String srcIp = conn.getSourceIp();

            // Ignore multicast, broadcast, loopback, and standard local discovery telemetry
            if (isMulticastOrBroadcast(dstIp) || isMulticastOrBroadcast(srcIp)) continue;
            if (isDiscoveryPort(conn.getDestinationPort()) || isDiscoveryPort(conn.getSourcePort())) continue;

            emitBeaconAlert(srcIp, dstIp,
                    "Possible C2 Beaconing: " + srcIp + " maintaining periodic low-bandwidth connection to " + dstIp,
                    packet);
        }
    }

    private void emitBeaconAlert(String srcIp, String dstIp, String message, CapturedPacket packet) {
        String key = srcIp + "->" + dstIp;
        synchronized (alertedConnections) {
            if (!alertedConnections.contains(key)) {
                enforceAlertedCapacity();
                alertedConnections.add(key);

                String correlationKey = "BEACONING:" + key;
                threatEngine.addThreat(new Threat(
                        ThreatType.BEACONING,
                        ThreatLevel.MEDIUM,
                        srcIp,
                        message,
                        Threat.getDefaultRemediation(ThreatType.BEACONING),
                        correlationKey,
                        packet
                ));
            }
        }
    }

    private static class FlowTiming {
        private static final int MAX_GAPS = 10;
        private final long[] gaps = new long[MAX_GAPS];
        private int count = 0;
        private int index = 0;
        private long lastTimestamp = -1L;

        synchronized boolean record(long timestampMillis) {
            if (lastTimestamp < 0) {
                lastTimestamp = timestampMillis;
                return false;
            }
            long gap = timestampMillis - lastTimestamp;
            lastTimestamp = timestampMillis;
            if (gap < 1000) return false; // ignore sub-second bursts in the same exchange
            gaps[index] = gap;
            index = (index + 1) % MAX_GAPS;
            if (count < MAX_GAPS) count++;
            if (count < 6) return false;

            double sum = 0;
            for (int i = 0; i < count; i++) sum += gaps[i];
            double mean = sum / count;
            if (mean < 1000) return false;
            double var = 0;
            for (int i = 0; i < count; i++) {
                double d = gaps[i] - mean;
                var += d * d;
            }
            double stddev = Math.sqrt(var / count);
            return (stddev / mean) < 0.2;
        }
    }

    private void enforceAlertedCapacity() {
        if (alertedConnections.size() >= MAX_ALERTED_CONNECTIONS) {
            int toRemove = 100;
            Iterator<String> it = alertedConnections.iterator();
            while (it.hasNext() && toRemove > 0) {
                it.next();
                it.remove();
                toRemove--;
            }
        }
    }

    public void clear() {
        synchronized (alertedConnections) {
            alertedConnections.clear();
        }
        flowTimings.clear();
        latestPacketTimeMillis = 0L;
        lastSweepMillis = Long.MIN_VALUE;
    }

    public static boolean isMulticastOrBroadcast(String ip) {
        if (ip == null || ip.isBlank() || "-".equals(ip)) return true;
        // IPv4 Multicast: 224.0.0.0/4 (224.0.0.0 - 239.255.255.255)
        if (ip.startsWith("224.") || ip.startsWith("225.") || ip.startsWith("226.") || ip.startsWith("227.")
                || ip.startsWith("228.") || ip.startsWith("229.") || ip.startsWith("230.") || ip.startsWith("231.")
                || ip.startsWith("232.") || ip.startsWith("233.") || ip.startsWith("234.") || ip.startsWith("235.")
                || ip.startsWith("236.") || ip.startsWith("237.") || ip.startsWith("238.") || ip.startsWith("239.")) {
            return true;
        }
        // IPv4 Broadcast
        if (ip.equals("255.255.255.255") || ip.endsWith(".255")) {
            return true;
        }
        // IPv6 Multicast (ff00::/8)
        String lower = ip.toLowerCase();
        if (lower.startsWith("ff0") || lower.startsWith("ff1") || lower.startsWith("ff2") || lower.startsWith("ff")) {
            return true;
        }
        // IPv6 Link-Local (fe80::/10)
        if (lower.startsWith("fe80:")) {
            return true;
        }
        // Loopback and unspecified
        if (ip.startsWith("127.") || "::1".equals(ip) || "0.0.0.0".equals(ip) || "::".equals(ip)) {
            return true;
        }
        return false;
    }

    private static boolean isDiscoveryPort(String portStr) {
        if (portStr == null) return false;
        try {
            int port = Integer.parseInt(portStr);
            return port == 5353  // mDNS
                    || port == 5355 // LLMNR
                    || port == 1900 // SSDP
                    || port == 137  // NetBIOS Name Service
                    || port == 138  // NetBIOS Datagram
                    || port == 139  // NetBIOS Session
                    || port == 3702 // WS-Discovery
                    || port == 67   // DHCP Server
                    || port == 68   // DHCP Client
                    || port == 546  // DHCPv6 Client
                    || port == 547  // DHCPv6 Server
                    || port == 123; // NTP
        } catch (NumberFormatException e) {
            return false;
        }
    }
}