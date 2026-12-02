package com.tracix.analytics;

import com.tracix.model.CapturedPacket;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ConnectionManager {

    public static final int MAX_CONNECTIONS = 10_000;
    public static final long DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000L; // 15 minutes

    private final ConcurrentHashMap<String, Connection> activeConnections = new ConcurrentHashMap<>();
    private volatile long lastEvictionTime = 0;

    public Connection processPacket(CapturedPacket packet) {
        if (packet == null) return null;

        String srcIp = packet.getSource();
        String dstIp = packet.getDestination();
        String srcPort = packet.getSourcePort();
        String dstPort = packet.getDestinationPort();
        String protocol = packet.getProtocol();

        if (srcPort == null || "-".equals(srcPort)) srcPort = "0";
        if (dstPort == null || "-".equals(dstPort)) dstPort = "0";

        final String finalSrcIp = srcIp;
        final String finalSrcPort = srcPort;
        final String finalDstIp = dstIp;
        final String finalDstPort = dstPort;
        final String finalProtocol = protocol;
        final long packetTime = packet.getTimestamp() != null
                ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();

        String side1 = finalSrcIp + ":" + finalSrcPort;
        String side2 = finalDstIp + ":" + finalDstPort;
        String key = (side1.compareTo(side2) < 0)
                ? side1 + " <-> " + side2 + " [" + finalProtocol + "]"
                : side2 + " <-> " + side1 + " [" + finalProtocol + "]";

        // Bounded capacity check: periodically evict stale flows if approaching threshold
        if (activeConnections.size() >= MAX_CONNECTIONS) {
            enforceCapacityLimit();
        }

        return activeConnections.compute(key, (k, existingConnection) -> {
            if (existingConnection == null) {
                Connection newConnection = new Connection(finalSrcIp, finalDstIp, finalSrcPort, finalDstPort, finalProtocol, packetTime);
                newConnection.addPacket(finalSrcIp, packet.getLength(), packetTime);
                return newConnection;
            } else {
                existingConnection.addPacket(finalSrcIp, packet.getLength(), packetTime);
                return existingConnection;
            }
        });
    }

    public int evictStaleConnections(long idleTimeoutMs) {
        long now = System.currentTimeMillis();
        int evicted = 0;
        Iterator<Map.Entry<String, Connection>> it = activeConnections.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Connection> entry = it.next();
            if (now - entry.getValue().getLastSeen() > idleTimeoutMs) {
                it.remove();
                evicted++;
            }
        }
        return evicted;
    }

    private synchronized void enforceCapacityLimit() {
        long now = System.currentTimeMillis();
        if (now - lastEvictionTime < 2000) return; // Throttle sweeps to once per 2 seconds
        lastEvictionTime = now;

        // Pass 1: Evict flows inactive for more than 5 minutes
        int removed = evictStaleConnections(5 * 60 * 1000L);

        // Pass 2: If still overflowing, evict oldest 10% of connections
        if (activeConnections.size() >= MAX_CONNECTIONS) {
            int toRemove = activeConnections.size() / 10;
            Iterator<String> it = activeConnections.keySet().iterator();
            while (it.hasNext() && toRemove > 0) {
                it.next();
                it.remove();
                toRemove--;
            }
        }
    }

    public List<Connection> getActiveConnections() {
        return new ArrayList<>(activeConnections.values());
    }

    public Collection<Connection> getActiveConnectionsView() {
        return Collections.unmodifiableCollection(activeConnections.values());
    }

    public int getConnectionCount() {
        return activeConnections.size();
    }

    public void clear() {
        activeConnections.clear();
    }
}
