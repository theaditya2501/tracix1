package com.tracix.statistics;

import com.tracix.model.CapturedPacket;

import java.util.HashMap;
import java.util.Map;

public class StatisticsService {

    private int totalPackets = 0;
    private long totalBytes = 0;
    private long firstPacketTimeMillis = 0;
    private long lastRateSampleTimeMillis = 0;
    private int lastRateSamplePackets = 0;
    private long lastRateSampleBytes = 0;
    private double packetsPerSecond = 0;
    private double bytesPerSecond = 0;

    private final Map<String, Integer> protocolCounts = new HashMap<>();

    public synchronized void addPacket(CapturedPacket packet) {

        long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();

        totalPackets++;

        totalBytes += packet.getLength();

        protocolCounts.merge(packet.getProtocol(), 1, Integer::sum);

        updateRates(now);
    }

    public synchronized int getTotalPackets() {
        return totalPackets;
    }

    public synchronized long getTotalBytes() {
        return totalBytes;
    }

    public synchronized int getProtocolCount(String protocol) {
        return protocolCounts.getOrDefault(protocol, 0);
    }

    public synchronized int getTcpPackets() {
        return getProtocolCount("TCP")
                + getProtocolCount("HTTP")
                + getProtocolCount("HTTPS")
                + getProtocolCount("SSH");
    }

    public synchronized int getUdpPackets() {
        return getProtocolCount("UDP");
    }

    public synchronized int getDnsPackets() {
        return getProtocolCount("DNS");
    }

    public synchronized int getArpPackets() {
        return getProtocolCount("ARP");
    }

    public synchronized int getHttpsPackets() {
        return getProtocolCount("HTTPS");
    }

    public synchronized int getHttpPackets() {
        return getProtocolCount("HTTP");
    }

    public synchronized int getTlsPackets() {
        return getProtocolCount("TLS") + getProtocolCount("HTTPS");
    }

    public synchronized int getQuicPackets() {
        return getProtocolCount("QUIC");
    }

    public synchronized int getDhcpPackets() {
        return getProtocolCount("DHCP");
    }

    public synchronized int getMdnsPackets() {
        return getProtocolCount("mDNS");
    }

    public synchronized Map<String, Integer> getProtocolCounts() {
        return new HashMap<>(protocolCounts);
    }

    public synchronized double getPacketsPerSecond() {
        return packetsPerSecond;
    }

    public synchronized double getBytesPerSecond() {
        return bytesPerSecond;
    }

    public synchronized double getAveragePacketSize() {

        if (totalPackets == 0) {
            return 0;
        }

        return (double) totalBytes / totalPackets;
    }

    public synchronized void reset() {

        totalPackets = 0;
        totalBytes = 0;
        firstPacketTimeMillis = 0;
        lastRateSampleTimeMillis = 0;
        lastRateSamplePackets = 0;
        lastRateSampleBytes = 0;
        packetsPerSecond = 0;
        bytesPerSecond = 0;
        protocolCounts.clear();
    }

    private void updateRates(long now) {

        if (firstPacketTimeMillis == 0) {
            firstPacketTimeMillis = now;
            lastRateSampleTimeMillis = now;
            lastRateSamplePackets = totalPackets;
            lastRateSampleBytes = totalBytes;
            return;
        }

        long elapsedMillis = now - lastRateSampleTimeMillis;

        if (elapsedMillis < 1000) {
            return;
        }

        double elapsedSeconds = elapsedMillis / 1000.0;

        packetsPerSecond =
                (totalPackets - lastRateSamplePackets) / elapsedSeconds;

        bytesPerSecond =
                (totalBytes - lastRateSampleBytes) / elapsedSeconds;

        lastRateSampleTimeMillis = now;
        lastRateSamplePackets = totalPackets;
        lastRateSampleBytes = totalBytes;
    }
}
