package com.tracix.security;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public class WhitelistEntry {
    private final String ip;
    private final String hostname;
    private final String reason;
    private final String createdAt;
    private final long expiresAtMillis;
    private final boolean temporary;

    @JsonCreator
    public WhitelistEntry(
            @JsonProperty("ip") String ip,
            @JsonProperty("hostname") String hostname,
            @JsonProperty("reason") String reason,
            @JsonProperty("createdAt") String createdAt,
            @JsonProperty("expiresAtMillis") long expiresAtMillis,
            @JsonProperty("temporary") boolean temporary) {
        this.ip = ip != null ? ip.trim() : "";
        this.hostname = hostname != null ? hostname.trim() : "-";
        this.reason = reason != null ? reason.trim() : "Whitelisted by user";
        this.createdAt = createdAt != null ? createdAt : LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        this.expiresAtMillis = expiresAtMillis;
        this.temporary = temporary;
    }

    public static WhitelistEntry permanent(String ip, String hostname, String reason) {
        return new WhitelistEntry(ip, hostname, reason, null, 0, false);
    }

    public static WhitelistEntry temporary(String ip, String hostname, String reason, long durationSeconds) {
        long expires = System.currentTimeMillis() + (durationSeconds * 1000);
        return new WhitelistEntry(ip, hostname, reason, null, expires, true);
    }

    public String getIp() { return ip; }
    public String getHostname() { return hostname; }
    public String getReason() { return reason; }
    public String getCreatedAt() { return createdAt; }
    public long getExpiresAtMillis() { return expiresAtMillis; }
    public boolean isTemporary() { return temporary; }

    @JsonIgnore
    public boolean isExpired() {
        if (!temporary || expiresAtMillis <= 0) return false;
        return System.currentTimeMillis() > expiresAtMillis;
    }

    @JsonIgnore
    public String getExpiresAtString() {
        if (!temporary || expiresAtMillis <= 0) return "Never (Permanent)";
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(expiresAtMillis), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
    }
}
