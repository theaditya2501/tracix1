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

        // Strict whitelist suppression (ARP_SPOOF and MITM ignore the IP whitelist
        // because their source IP is the impersonated host, typically the gateway)
        if (threat.getType() != ThreatType.ARP_SPOOF
                && threat.getType() != ThreatType.MITM
                && isWhitelisted(threat.getSourceIp())) {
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

        // Keep memory bounded at MAX_ACTIVE_THREATS: evict resolved threats first,
        // then the oldest of the least severe threats so critical alerts survive.
        while (activeThreats.size() > MAX_ACTIVE_THREATS) {
            int victimIndex = -1;
            for (int i = 0; i < activeThreats.size(); i++) {
                if (activeThreats.get(i).isResolved()) {
                    victimIndex = i;
                    break;
                }
            }
            if (victimIndex == -1) {
                int lowestRank = Integer.MAX_VALUE;
                for (int i = 0; i < activeThreats.size(); i++) {
                    int rank = severityRank(activeThreats.get(i).getLevel());
                    if (rank < lowestRank) {
                        lowestRank = rank;
                        victimIndex = i;
                    }
                }
            }
            activeThreats.remove(victimIndex >= 0 ? victimIndex : 0);
        }

        logger.warn("THREAT DETECTED: {}", threat);
    }

    private static int severityRank(ThreatLevel level) {
        if (level == null) return 0;
        return switch (level) {
            case INFO -> 0;
            case LOW -> 1;
            case MEDIUM -> 2;
            case HIGH -> 3;
            case CRITICAL -> 4;
        };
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
