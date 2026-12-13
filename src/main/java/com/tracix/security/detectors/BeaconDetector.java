package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class BeaconDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ALERTED_CONNECTIONS = 500;
    private final Set<String> alertedConnections = new LinkedHashSet<>();

    // Beaconing needs a connection alive for > 60 s, so sweeping the
    // connection table every 2 s loses nothing and keeps per-packet cost flat
    // regardless of how many connections are open.
    static final long SWEEP_INTERVAL_NANOS = 2_000_000_000L;
    private long lastSweepNanos = Long.MIN_VALUE;

    public BeaconDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (activeConnections == null || activeConnections.isEmpty()) return;

        long now = System.nanoTime();
        if (lastSweepNanos != Long.MIN_VALUE && now - lastSweepNanos < SWEEP_INTERVAL_NANOS) return;
        lastSweepNanos = now;

        for (Connection conn : activeConnections) {
            // Cheap numeric test first: long-lived, few packets, low bandwidth.
            if (conn.getDurationSeconds() <= 60 || conn.getPacketCount() >= 20 || conn.getTotalBytes() >= 5000) continue;

            String dstIp = conn.getDestinationIp();
            String srcIp = conn.getSourceIp();

            // Ignore multicast, broadcast, loopback, and standard local discovery telemetry
            if (isMulticastOrBroadcast(dstIp) || isMulticastOrBroadcast(srcIp)) continue;
            if (isDiscoveryPort(conn.getDestinationPort()) || isDiscoveryPort(conn.getSourcePort())) continue;

            {
                String key = srcIp + "->" + dstIp;
                synchronized (alertedConnections) {
                    if (!alertedConnections.contains(key)) {
                        enforceAlertedCapacity();
                        alertedConnections.add(key);

                        String correlationKey = "BEACONING:" + srcIp + "->" + dstIp;
                        threatEngine.addThreat(new Threat(
                                ThreatType.BEACONING,
                                ThreatLevel.MEDIUM,
                                srcIp,
                                "Possible C2 Beaconing: " + srcIp + " maintaining periodic low-bandwidth connection to " + dstIp,
                                Threat.getDefaultRemediation(ThreatType.BEACONING),
                                correlationKey,
                                packet
                        ));
                    }
                }
            }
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
        lastSweepNanos = Long.MIN_VALUE;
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