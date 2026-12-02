package com.tracix.analytics;

public class DomainStat {
    private final String domain;
    private long totalBytes;
    private int connectionCount;

    public DomainStat(String domain) {
        this.domain = domain;
        this.totalBytes = 0;
        this.connectionCount = 0;
    }

    public void addBytes(long bytes) {
        this.totalBytes += bytes;
    }

    public void incrementConnections() {
        this.connectionCount++;
    }
    public void setConnectionCount(int count) {
        this.connectionCount = count;
    }

    public String getDomain() { return domain; }
    public long getTotalBytes() { return totalBytes; }
    public int getConnectionCount() { return connectionCount; }
}