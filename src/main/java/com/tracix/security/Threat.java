package com.tracix.security;

import com.tracix.model.CapturedPacket;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public class Threat {
    private final ThreatType type;
    private final ThreatLevel level;
    private final String sourceIp;
    private final String description;
    private final String remediationAdvice;
    private final String timestamp;
    private final CapturedPacket evidencePacket;
    private volatile ThreatStatus status = ThreatStatus.NEW;

    // Deduplication, occurrence counting & correlation (Items 13 & 14)
    private volatile int occurrences = 1;
    private final long firstSeenTimestampMillis;
    private volatile long lastSeenTimestampMillis;
    private final String correlationKey;

    public Threat(ThreatType type, ThreatLevel level, String sourceIp, String description, CapturedPacket evidencePacket) {
        this(type, level, sourceIp, description, getDefaultRemediation(type), evidencePacket);
    }

    public Threat(ThreatType type, ThreatLevel level, String sourceIp, String description, String remediationAdvice, CapturedPacket evidencePacket) {
        this(type, level, sourceIp, description, remediationAdvice, type.name() + ":" + (sourceIp != null ? sourceIp.toLowerCase() : "-"), evidencePacket);
    }

    public Threat(ThreatType type, ThreatLevel level, String sourceIp, String description, String remediationAdvice, String correlationKey, CapturedPacket evidencePacket) {
        this.type = type;
        this.level = level;
        this.sourceIp = sourceIp;
        this.description = description;
        this.remediationAdvice = remediationAdvice != null ? remediationAdvice : getDefaultRemediation(type);
        this.evidencePacket = evidencePacket;
        long now = evidencePacket != null && evidencePacket.getTimestamp() != null
                ? evidencePacket.getTimestamp().toEpochMilli() : System.currentTimeMillis();
        this.firstSeenTimestampMillis = now;
        this.lastSeenTimestampMillis = now;
        this.timestamp = LocalTime.ofInstant(Instant.ofEpochMilli(now), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        this.correlationKey = correlationKey != null ? correlationKey : (type.name() + ":" + (sourceIp != null ? sourceIp.toLowerCase() : "-"));
    }

    public ThreatType getType() { return type; }
    public ThreatLevel getLevel() { return level; }
    public String getSourceIp() { return sourceIp; }
    public String getDescription() { return description; }
    public String getRemediationAdvice() { return remediationAdvice; }
    public String getTimestamp() { return timestamp; }
    public CapturedPacket getEvidencePacket() { return evidencePacket; }

    public ThreatStatus getStatus() { return status; }
    public void setStatus(ThreatStatus status) {
        if (status != null) {
            this.status = status;
        }
    }

    public boolean isResolved() {
        return status == ThreatStatus.RESOLVED || status == ThreatStatus.FALSE_POSITIVE;
    }

    public void setResolved(boolean resolved) {
        this.status = resolved ? ThreatStatus.RESOLVED : ThreatStatus.NEW;
    }

    public int getOccurrences() { return occurrences; }
    public synchronized void incrementOccurrences() {
        incrementOccurrences(System.currentTimeMillis());
    }

    public synchronized void incrementOccurrences(long timestampMillis) {
        if (this.occurrences < 1_000_000_000) {
            this.occurrences++;
        }
        this.lastSeenTimestampMillis = Math.max(this.lastSeenTimestampMillis, timestampMillis);
    }

    public long getFirstSeenTimestampMillis() { return firstSeenTimestampMillis; }
    public long getLastSeenTimestampMillis() { return lastSeenTimestampMillis; }
    public String getCorrelationKey() { return correlationKey; }

    public String getLastSeenTimeString() {
        return LocalTime.ofInstant(Instant.ofEpochMilli(lastSeenTimestampMillis), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
    }

    public static String getDefaultRemediation(ThreatType type) {
        if (type == null) return "Audit host traffic and verify endpoint security.";
        switch (type) {
            case PORT_SCAN:
                return "Block IP at edge firewall; close or restrict unneeded listening TCP/UDP ports.";
            case SYN_FLOOD:
                return "Enable TCP SYN cookies on OS kernel; configure firewall rate-limiting rules.";
            case ARP_SPOOF:
                return "Configure Dynamic ARP Inspection (DAI) on switch; establish static ARP bindings.";
            case DNS_SPOOF:
                return "Enforce DNS-over-HTTPS (DoH) / DNSSEC; verify DNS server integrity.";
            case MITM:
                return "Enforce strict HSTS policies; immediately isolate affected local network segment.";
            case BEACONING:
                return "Quarantine infected host; inspect active process tree and network sockets for C2 malware.";
            case DATA_EXFILTRATION:
                return "Sever outbound session immediately; capture endpoint memory dump for forensics.";
            case DDOS:
                return "Apply upstream volumetric traffic scrubbing; throttle aggressive UDP/ICMP floods.";
            case WEAK_TLS:
                return "Deprecate TLS 1.0/1.1; enforce TLS 1.2+ with forward-secure ECDHE cipher suites.";
            case INSECURE_HTTP:
                return "Redirect cleartext HTTP to HTTPS; configure HTTP Strict Transport Security (HSTS).";
            case SUSPICIOUS_DOMAIN:
                return "Sinkhole domain in local resolver; block outbound connections to destination IP.";
            case NEW_DEVICE:
                return "Verify MAC address against asset directory; place unknown hardware in quarantine VLAN.";
            default:
                return "Audit host traffic and verify endpoint security posture.";
        }
    }

    @Override
    public String toString() {
        String countStr = occurrences > 1 ? " [x" + occurrences + "]" : "";
        return "[" + timestamp + "] " + level + " - " + type + ": " + description + " (Src: " + sourceIp + ")" + countStr + " [" + status + "]";
    }
}
