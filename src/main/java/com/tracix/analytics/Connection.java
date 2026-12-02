package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class Connection {

    private final String sourceIp;
    private final String destinationIp;
    private final String sourcePort;
    private final String destinationPort;
    private final String protocol;

    private int packetCount;
    private long totalBytes;

    private long uploadBytes;
    private long downloadBytes;
    private final long firstSeen;
    private long lastSeen;

    // Application and Behavioral Metadata
    private volatile AppInfo application;
    private volatile String domain;
    private volatile String activity;

    // Bounded in-memory telemetry for sparklines (max 30 samples, zero JavaFX dependencies)
    private final List<Double> trafficHistory = new ArrayList<>(32);

    public Connection(
            String sourceIp,
            String destinationIp,
            String sourcePort,
            String destinationPort,
            String protocol
    ) {
        this(sourceIp, destinationIp, sourcePort, destinationPort, protocol, System.currentTimeMillis());
    }

    public Connection(
            String sourceIp,
            String destinationIp,
            String sourcePort,
            String destinationPort,
            String protocol,
            long firstSeen
    ) {
        this.sourceIp = sourceIp;
        this.destinationIp = destinationIp;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocol = protocol;

        this.packetCount = 0;
        this.totalBytes = 0;
        this.uploadBytes = 0;
        this.downloadBytes = 0;
        this.firstSeen = firstSeen;
        this.lastSeen = firstSeen;
    }

    public void addPacket(String packetSourceIp, int bytes) {
        addPacket(packetSourceIp, bytes, System.currentTimeMillis());
    }

    public void addPacket(String packetSourceIp, int bytes, long timestampMillis) {
        packetCount++;
        totalBytes += bytes;
        lastSeen = Math.max(lastSeen, timestampMillis);

        if (packetSourceIp.equals(sourceIp)) {
            uploadBytes += bytes;
        } else {
            downloadBytes += bytes;
        }
    }

    public String getSourceIp() { return sourceIp; }
    public String getDestinationIp() { return destinationIp; }
    public String getSourcePort() { return sourcePort; }
    public String getDestinationPort() { return destinationPort; }
    public String getProtocol() { return protocol; }

    public int getPacketCount() { return packetCount; }
    public long getTotalBytes() { return totalBytes; }
    public long getUploadBytes() { return uploadBytes; }
    public long getDownloadBytes() { return downloadBytes; }

    public long getFirstSeen() { return firstSeen; }
    public long getLastSeen() { return lastSeen; }

    public long getDurationSeconds() {
        return (lastSeen - firstSeen) / 1000;
    }

    public synchronized void addTrafficSample(double deltaBytes) {
        trafficHistory.add(deltaBytes);
        if (trafficHistory.size() > 30) {
            trafficHistory.remove(0);
        }
    }

    public synchronized List<Double> getTrafficHistorySnapshot() {
        return new ArrayList<>(trafficHistory);
    }

    public synchronized List<Double> getTrafficHistory() {
        return trafficHistory;
    }

    public AppInfo getApplication() { return application; }
    public void setApplication(AppInfo application) { this.application = application; }

    public String getDomain() { return domain; }
    public void setDomain(String domain) { this.domain = domain; }

    public String getActivity() {
        if (activity != null && !activity.isBlank()) return activity;
        if (application != null) {
            return application.inferActivity(uploadBytes, downloadBytes, getDurationSeconds());
        }
        return null;
    }
    public void setActivity(String activity) { this.activity = activity; }

    public String getServiceName() {
        if (application != null) {
            return application.getName();
        }
        if (domain != null && !domain.isBlank()) {
            return domain;
        }

        int dst = parsePort(destinationPort);
        int src = parsePort(sourcePort);
        int port = (dst > 0 && dst < 49152) ? dst : src;

        switch (port) {
            case 80: return "HTTP (Web)";
            case 443: return "HTTPS (Encrypted Web)";
            case 53: return "DNS (Domain Query)";
            case 853: return "DNS-over-TLS";
            case 22: return "SSH (Remote Shell)";
            case 21: return "FTP (File Transfer)";
            case 23: return "Telnet";
            case 25: return "SMTP (Mail)";
            case 110: return "POP3 (Mail)";
            case 143: return "IMAP (Mail)";
            case 993: return "IMAPS (Encrypted Mail)";
            case 995: return "POP3S (Encrypted Mail)";
            case 587:
            case 465: return "SMTPS (Encrypted Mail)";
            case 67:
            case 68: return "DHCP (IP Config)";
            case 123: return "NTP (Time Sync)";
            case 137:
            case 138:
            case 139: return "NetBIOS (LAN)";
            case 445: return "SMB (File Share)";
            case 1900: return "SSDP / UPnP";
            case 5353: return "mDNS / Bonjour";
            case 3389: return "RDP (Remote Desktop)";
            case 5900: return "VNC";
            case 8080: return "HTTP-Alt / Proxy";
            case 8443: return "HTTPS-Alt";
            case 1883:
            case 8883: return "MQTT (IoT)";
            default:
                if (protocol != null && !protocol.isBlank()) {
                    return protocol.toUpperCase() + (port > 0 ? " :" + port : "");
                }
                return (port > 0) ? "Port " + port : "Standard Flow";
        }
    }

    private static int parsePort(String p) {
        if (p == null || p.isBlank()) return -1;
        try {
            return Integer.parseInt(p.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    public String getFlowDirection() {
        boolean srcLocal = isLocalIp(sourceIp);
        boolean dstLocal = isLocalIp(destinationIp);
        if (srcLocal && !dstLocal) return "Outbound (LAN \u2192 WAN)";
        if (!srcLocal && dstLocal) return "Inbound (WAN \u2192 LAN)";
        if (srcLocal && dstLocal) return "Internal (LAN \u2194 LAN)";
        return "External Transit";
    }

    public static boolean isLocalIp(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String trimmed = ip.trim();
        if (trimmed.startsWith("127.") || trimmed.equals("::1") || trimmed.equalsIgnoreCase("localhost")) return true;
        if (trimmed.startsWith("10.") || trimmed.startsWith("192.168.")) return true;
        if (trimmed.startsWith("169.254.")) return true;
        if (trimmed.startsWith("fe80:")) return true;
        if (trimmed.startsWith("172.")) {
            String[] parts = trimmed.split("\\.");
            if (parts.length >= 2) {
                try {
                    int second = Integer.parseInt(parts[1]);
                    return second >= 16 && second <= 31;
                } catch (NumberFormatException ignored) {}
            }
        }
        return false;
    }

    public String getStatus() {
        long ageMs = System.currentTimeMillis() - lastSeen;
        if (ageMs < 10_000) return "ACTIVE";
        if (ageMs < 60_000) return "IDLE";
        return "CLOSING";
    }

    public static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }
}
