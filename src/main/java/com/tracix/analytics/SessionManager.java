package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.TcpPacket;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

public class SessionManager {

    private final ConcurrentHashMap<String, Session> activeSessions = new ConcurrentHashMap<>();
    private final DomainManager domainManager;

    public SessionManager(DomainManager domainManager) {
        this.domainManager = domainManager;
    }

    public static final int MAX_SESSIONS = 5_000;
    private volatile long lastEvictionTime = 0;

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

        final String finalLocalIp = localIp;
        final boolean finalIsUpload = isUpload;

        // Check if TCP connection is terminating (FIN/RST)
        boolean isTerminating = false;
        if (packet.getRawPacket() != null && packet.getRawPacket().contains(TcpPacket.class)) {
            TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                isTerminating = tcp.getHeader().getFin() || tcp.getHeader().getRst();
            }
        }
        final boolean terminating = isTerminating;

        if (activeSessions.size() >= MAX_SESSIONS) {
            enforceSessionCapacity();
        }

        activeSessions.compute(sessionKey, (key, existingSession) -> {
            if (existingSession == null) {
                Session newSession = new Session(key, packetTime);
                newSession.setHostIp(finalLocalIp);
                if (finalIsUpload) newSession.addUpload(bytes, packetTime);
                else newSession.addDownload(bytes, packetTime);
                if (terminating) newSession.close();
                return newSession;
            } else {
                existingSession.setHostIp(finalLocalIp);
                if (finalIsUpload) existingSession.addUpload(bytes, packetTime);
                else existingSession.addDownload(bytes, packetTime);
                if (terminating) existingSession.close();
                return existingSession;
            }
        });
    }

    private synchronized void enforceSessionCapacity() {
        long now = System.currentTimeMillis();
        if (now - lastEvictionTime < 2000) return;
        lastEvictionTime = now;

        // Evict closed sessions or sessions inactive > 30 minutes
        long timeout = 30 * 60 * 1000L;
        activeSessions.entrySet().removeIf(entry -> {
            Session s = entry.getValue();
            return s.getState() == SessionState.CLOSED || s.getState() == SessionState.EXPIRED || (now - s.getLastSeen() > timeout);
        });

        if (activeSessions.size() >= MAX_SESSIONS) {
            int toRemove = activeSessions.size() / 10;
            java.util.Iterator<String> it = activeSessions.keySet().iterator();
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

    public List<Session> getActiveSessions() {
        long now = System.currentTimeMillis();
        List<Session> sessions = new ArrayList<>(activeSessions.values());
        for (Session session : sessions) {
            session.evaluateLifecycle(now);
        }
        sessions.sort((s1, s2) -> Long.compare(s2.getTotalBytes(), s1.getTotalBytes()));
        return sessions;
    }

    public void clear() {
        activeSessions.clear();
    }
}
