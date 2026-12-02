package com.tracix.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

public class ThreatEngine {
    private static final Logger logger = LoggerFactory.getLogger(ThreatEngine.class);
    private static final int MAX_ACTIVE_THREATS = 200;

    private final CopyOnWriteArrayList<Threat> activeThreats = new CopyOnWriteArrayList<>();
    private final WhitelistManager whitelistManager;

    public ThreatEngine() {
        this(new WhitelistManager());
    }

    public ThreatEngine(WhitelistManager whitelistManager) {
        this.whitelistManager = whitelistManager != null ? whitelistManager : new WhitelistManager();
    }

    public void addThreat(Threat threat) {
        if (threat == null || threat.getSourceIp() == null) return;

        // Strict whitelist suppression
        if (isWhitelisted(threat.getSourceIp())) {
            if (logger.isDebugEnabled()) {
                logger.debug("Suppressed threat from whitelisted IP: {}", threat.getSourceIp());
            }
            return;
        }

        String correlationKey = threat.getCorrelationKey();

        // Alert correlation & deduplication: Aggregate into any existing unresolved incident
        for (Threat existing : activeThreats) {
            if (!existing.isResolved() && existing.getCorrelationKey().equalsIgnoreCase(correlationKey)) {
                existing.incrementOccurrences(threat.getLastSeenTimestampMillis());
                int count = existing.getOccurrences();
                if (logger.isDebugEnabled() && (count <= 5 || count % 100 == 0)) {
                    logger.debug("Correlated threat occurrence: {} (Total: {})", correlationKey, count);
                }
                return;
            }
        }

        activeThreats.add(threat);

        // Keep memory bounded at MAX_ACTIVE_THREATS, prioritizing eviction of resolved threats first
        while (activeThreats.size() > MAX_ACTIVE_THREATS) {
            boolean removedResolved = false;
            for (int i = 0; i < activeThreats.size(); i++) {
                if (activeThreats.get(i).isResolved()) {
                    activeThreats.remove(i);
                    removedResolved = true;
                    break;
                }
            }
            if (!removedResolved) {
                activeThreats.remove(0);
            }
        }

        logger.warn("THREAT DETECTED: {}", threat);
    }

    public void setThreatStatus(Threat threat, ThreatStatus status) {
        if (threat != null && status != null) {
            threat.setStatus(status);
            logger.info("Threat status updated to {}: {}", status, threat.getCorrelationKey());
        }
    }

    public void resolveThreat(Threat threat) {
        setThreatStatus(threat, ThreatStatus.RESOLVED);
    }

    public void resolveThreatsByIp(String ip) {
        if (ip == null || ip.isBlank()) return;
        for (Threat t : activeThreats) {
            if (ip.equalsIgnoreCase(t.getSourceIp())) {
                t.setStatus(ThreatStatus.RESOLVED);
            }
        }
    }

    public void whitelistIp(String ip) {
        whitelistIp(ip, "-", "Manual User Whitelist");
    }

    public void whitelistIp(String ip, String hostname, String reason) {
        if (ip != null && !ip.isBlank()) {
            whitelistManager.addEntry(WhitelistEntry.permanent(ip, hostname, reason));
            resolveThreatsByIp(ip);
        }
    }

    public void whitelistIpTemporary(String ip, String hostname, String reason, long durationSeconds) {
        if (ip != null && !ip.isBlank()) {
            whitelistManager.addEntry(WhitelistEntry.temporary(ip, hostname, reason, durationSeconds));
            resolveThreatsByIp(ip);
        }
    }

    public void removeWhitelistIp(String ip) {
        if (ip != null) {
            whitelistManager.removeEntry(ip);
        }
    }

    public boolean isWhitelisted(String ip) {
        return ip != null && whitelistManager.isWhitelisted(ip);
    }

    public Set<String> getWhitelistedIps() {
        return whitelistManager.getWhitelistedIps();
    }

    public WhitelistManager getWhitelistManager() {
        return whitelistManager;
    }

    public List<Threat> getActiveThreats() {
        List<Threat> sorted = new ArrayList<>(activeThreats);
        Collections.reverse(sorted); // Newest first
        return sorted;
    }

    public void clear() {
        activeThreats.clear();
    }
}
