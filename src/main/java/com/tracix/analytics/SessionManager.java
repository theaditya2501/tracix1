package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.TcpPacket;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class SessionManager {

    private static final long SNAPSHOT_INTERVAL_MS = 500L;
    public static final int MAX_SESSIONS = 5_000;

    private final Map<String, Session> activeSessions = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Session> eldest) {
                    return size() > MAX_SESSIONS;
                }
            });
    private final DomainManager domainManager;
    private final Clock clock;
    private volatile List<Session> cachedSnapshot = List.of();
    private volatile long lastSnapshotTimeMillis = 0L;

    public SessionManager(DomainManager domainManager) {
        this(domainManager, Clock.systemUTC());
    }

    public SessionManager(DomainManager domainManager, Clock clock) {
        this.domainManager = domainManager;
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    public void processPacket(CapturedPacket packet) {
        if (packet == null) return;

        String srcIp = packet.getSource();
        String dstIp = packet.getDestination();
        int bytes = packet.getLength();
        long packetTime = packet.getTimestamp() != null
                ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();

        String sessionKey = domainManager.getDomain(dstIp);
        if (sessionKey == null) sessionKey = domainManager.getDomain(srcIp);
        if (sessionKey == null) sessionKey = dstIp;

        boolean isUpload = isLocalIp(srcIp);

        // Determine which IP is the local device
        String localIp = isUpload ? srcIp : (isLocalIp(dstIp) ? dstIp : srcIp);

        // Check if TCP connection is terminating (FIN/RST)
        boolean isTerminating = false;
        if (packet.getRawPacket() != null && packet.getRawPacket().contains(TcpPacket.class)) {
            TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                isTerminating = tcp.getHeader().getFin() || tcp.getHeader().getRst();
            }
        }

        synchronized (activeSessions) {
            Session session = activeSessions.get(sessionKey);
            if (session == null) {
                session = new Session(sessionKey, packetTime);
                activeSessions.put(sessionKey, session);
            }
            session.setHostIp(localIp);
            if (isUpload) session.addUpload(bytes, packetTime);
            else session.addDownload(bytes, packetTime);
            if (isTerminating) session.close();
        }
    }

    private boolean isLocalIp(String ip) {
        return com.tracix.utils.NetworkUtils.isLocalIp(ip);
    }

    public List<Session> getActiveSessions() {
        long now = clock.millis();
        if (now - lastSnapshotTimeMillis < SNAPSHOT_INTERVAL_MS && !cachedSnapshot.isEmpty()) {
            return cachedSnapshot;
        }
        List<Session> sessions;
        synchronized (activeSessions) {
            sessions = new ArrayList<>(activeSessions.values());
        }
        for (Session session : sessions) {
            session.evaluateLifecycle(now);
        }
        com.tracix.utils.LiveSort.sortDescending(sessions, Session::getTotalBytes);
        List<Session> immutable = Collections.unmodifiableList(sessions);
        cachedSnapshot = immutable;
        lastSnapshotTimeMillis = now;
        return immutable;
    }

    public void clear() {
        synchronized (activeSessions) {
            activeSessions.clear();
        }
        cachedSnapshot = List.of();
        lastSnapshotTimeMillis = 0L;
    }
}
