package com.tracix.analytics;

import com.tracix.model.CapturedPacket;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ConnectionManager {

    public static final int MAX_CONNECTIONS = 10_000;
    public static final long DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000L; // 15 minutes
    private static final long SNAPSHOT_INTERVAL_MS = 500L;

    private final Map<String, Connection> activeConnections = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Connection> eldest) {
                    return size() > MAX_CONNECTIONS;
                }
            });
    private volatile List<Connection> cachedSnapshot = List.of();
    private volatile long lastSnapshotTimeMillis = 0L;
    private volatile boolean snapshotDirty = false;

    public Connection processPacket(CapturedPacket packet) {
        if (packet == null)
            return null;

        String srcIp = packet.getSource();
        String dstIp = packet.getDestination();
        String srcPort = packet.getSourcePort();
        String dstPort = packet.getDestinationPort();
        String protocol = packet.getProtocol();

        if (srcPort == null || "-".equals(srcPort))
            srcPort = "0";
        if (dstPort == null || "-".equals(dstPort))
            dstPort = "0";

        final long packetTime = packet.getTimestamp() != null
                ? packet.getTimestamp().toEpochMilli()
                : System.currentTimeMillis();

        String side1 = srcIp + ":" + srcPort;
        String side2 = dstIp + ":" + dstPort;
        String key = (side1.compareTo(side2) < 0)
                ? side1 + " <-> " + side2 + " [" + protocol + "]"
                : side2 + " <-> " + side1 + " [" + protocol + "]";

        Connection conn;
        synchronized (activeConnections) {
            conn = activeConnections.get(key);
            if (conn == null) {
                conn = new Connection(srcIp, dstIp, srcPort, dstPort, protocol, packetTime);
                activeConnections.put(key, conn);
            }
            conn.addPacket(srcIp, packet.getLength(), packetTime);
        }
        snapshotDirty = true;
        return conn;
    }

    public int evictStaleConnections(long idleTimeoutMs) {
        long now = System.currentTimeMillis();
        int evicted = 0;
        synchronized (activeConnections) {
            Iterator<Map.Entry<String, Connection>> it = activeConnections.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Connection> entry = it.next();
                if (now - entry.getValue().getLastSeen() > idleTimeoutMs) {
                    it.remove();
                    evicted++;
                }
            }
        }
        if (evicted > 0)
            snapshotDirty = true;
        return evicted;
    }

    public List<Connection> getActiveConnections() {
        long now = System.currentTimeMillis();
        if (!snapshotDirty && !cachedSnapshot.isEmpty()) {
            return new ArrayList<>(cachedSnapshot);
        }
        if (now - lastSnapshotTimeMillis < SNAPSHOT_INTERVAL_MS && !cachedSnapshot.isEmpty()) {
            return new ArrayList<>(cachedSnapshot);
        }
        List<Connection> copy;
        synchronized (activeConnections) {
            copy = new ArrayList<>(activeConnections.values());
        }
        cachedSnapshot = copy;
        lastSnapshotTimeMillis = now;
        snapshotDirty = false;
        return new ArrayList<>(copy);
    }

    public Collection<Connection> getActiveConnectionsView() {
        return getActiveConnections();
    }

    public int getConnectionCount() {
        synchronized (activeConnections) {
            return activeConnections.size();
        }
    }

    public void clear() {
        synchronized (activeConnections) {
            activeConnections.clear();
        }
        cachedSnapshot = List.of();
        snapshotDirty = false;
    }
}
