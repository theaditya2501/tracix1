package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;

public class Session {
    private final String domain;
    private String hostIp;
    private long uploadBytes;
    private long downloadBytes;
    private int packetCount;
    private int connectionCount;
    private final long startTime;
    private long lastSeen;

    private volatile AppInfo appInfo;
    private String activity = "Browsing";
    private String lastLoggedActivity = "";
    private volatile SessionState state = SessionState.NEW; // Item 12: Explicit lifecycle

    public Session(String domain) {
        this(domain, System.currentTimeMillis());
    }

    public Session(String domain, long startTimeMillis) {
        this.domain = domain;
        this.uploadBytes = 0;
        this.downloadBytes = 0;
        this.packetCount = 0;
        this.connectionCount = 0;
        this.startTime = startTimeMillis;
        this.lastSeen = this.startTime;
        this.state = SessionState.NEW;
    }

    public void setHostIp(String ip) {
        if (this.hostIp == null && ip != null) {
            this.hostIp = ip;
        }
    }

    public void addUpload(int bytes) {
        addUpload(bytes, System.currentTimeMillis());
    }

    public void addUpload(int bytes, long timestampMillis) {
        this.uploadBytes += bytes;
        this.packetCount++;
        this.lastSeen = Math.max(this.lastSeen, timestampMillis);
        if (this.state != SessionState.CLOSED) {
            this.state = SessionState.ACTIVE;
        }
    }

    public void addDownload(int bytes) {
        addDownload(bytes, System.currentTimeMillis());
    }

    public void addDownload(int bytes, long timestampMillis) {
        this.downloadBytes += bytes;
        this.packetCount++;
        this.lastSeen = Math.max(this.lastSeen, timestampMillis);
        if (this.state != SessionState.CLOSED) {
            this.state = SessionState.ACTIVE;
        }
    }

    public void incrementConnections() {
        this.connectionCount++;
    }

    public void setActivity(String activity) {
        this.activity = activity;
    }

    public SessionState getState() {
        return state;
    }

    public void setState(SessionState state) {
        if (state != null) {
            this.state = state;
        }
    }

    public void close() {
        this.state = SessionState.CLOSED;
    }

    public void evaluateLifecycle(long now) {
        if (this.state == SessionState.CLOSED) return;

        long idleTime = now - lastSeen;
        if (idleTime > 60_000) {
            this.state = SessionState.EXPIRED;
        } else if (idleTime > 15_000) {
            this.state = SessionState.IDLE;
        } else {
            this.state = SessionState.ACTIVE;
        }
    }

    public String getHostIp() { return hostIp; }
    public String getLastLoggedActivity() { return lastLoggedActivity; }
    public void setLastLoggedActivity(String activity) { this.lastLoggedActivity = activity; }

    public String getDomain() { return domain; }
    public long getUploadBytes() { return uploadBytes; }
    public long getDownloadBytes() { return downloadBytes; }
    public long getTotalBytes() { return uploadBytes + downloadBytes; }
    public int getPacketCount() { return packetCount; }
    public int getConnectionCount() { return connectionCount; }
    public long getStartTime() { return startTime; }
    public long getLastSeen() { return lastSeen; }
    public String getActivity() { return activity; }

    public AppInfo getAppInfo() { return appInfo; }
    public void setAppInfo(AppInfo appInfo) { this.appInfo = appInfo; }

    private static final java.time.format.DateTimeFormatter TIME_FMT =
            java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss");

    public long getDurationSeconds() {
        return Math.max(1, (lastSeen - startTime) / 1000);
    }

    public String getStartTimeString() {
        return java.time.LocalTime.ofInstant(
                java.time.Instant.ofEpochMilli(startTime), java.time.ZoneId.systemDefault()).format(TIME_FMT);
    }

    public String getLastSeenString() {
        return java.time.LocalTime.ofInstant(
                java.time.Instant.ofEpochMilli(lastSeen), java.time.ZoneId.systemDefault()).format(TIME_FMT);
    }

    public boolean isCallActivity() {
        String act = activity != null ? activity.toLowerCase(java.util.Locale.ROOT) : "";
        if (act.contains("call") || act.contains("voip") || act.contains("meeting") || act.contains("video conference")) {
            return true;
        }
        String appName = appInfo != null ? appInfo.getName() : "";
        if ("WhatsApp".equals(appName) || "Discord".equals(appName) || "Zoom".equals(appName)
                || "Microsoft Teams".equals(appName) || "Google Meet".equals(appName) || "Telegram".equals(appName)) {
            double upRate = uploadBytes / (double) Math.max(1, getDurationSeconds());
            return uploadBytes > 100_000 && downloadBytes > 100_000 && upRate > 6_000;
        }
        return false;
    }
}
