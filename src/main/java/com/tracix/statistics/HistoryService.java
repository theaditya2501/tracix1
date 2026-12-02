package com.tracix.statistics;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public class HistoryService {
    private static final Logger logger = LoggerFactory.getLogger(HistoryService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    public static class HistorySnapshot {
        private final long timestamp;
        private final long totalBytes;
        private final int totalPackets;
        private final double bytesPerSecond;
        private final double packetsPerSecond;
        private final int activeHostCount;
        private final int activeThreatCount;
        private final int securityScore;
        private final String topDomain;

        @JsonCreator
        public HistorySnapshot(
                @JsonProperty("timestamp") long timestamp,
                @JsonProperty("totalBytes") long totalBytes,
                @JsonProperty("totalPackets") int totalPackets,
                @JsonProperty("bytesPerSecond") double bytesPerSecond,
                @JsonProperty("packetsPerSecond") double packetsPerSecond,
                @JsonProperty("activeHostCount") int activeHostCount,
                @JsonProperty("activeThreatCount") int activeThreatCount,
                @JsonProperty("securityScore") int securityScore,
                @JsonProperty("topDomain") String topDomain) {
            this.timestamp = timestamp;
            this.totalBytes = totalBytes;
            this.totalPackets = totalPackets;
            this.bytesPerSecond = bytesPerSecond;
            this.packetsPerSecond = packetsPerSecond;
            this.activeHostCount = activeHostCount;
            this.activeThreatCount = activeThreatCount;
            this.securityScore = securityScore;
            this.topDomain = topDomain != null ? topDomain : "-";
        }

        public long getTimestamp() { return timestamp; }
        public long getTotalBytes() { return totalBytes; }
        public int getTotalPackets() { return totalPackets; }
        public double getBytesPerSecond() { return bytesPerSecond; }
        public double getPacketsPerSecond() { return packetsPerSecond; }
        public int getActiveHostCount() { return activeHostCount; }
        public int getActiveThreatCount() { return activeThreatCount; }
        public int getSecurityScore() { return securityScore; }
        public String getTopDomain() { return topDomain; }
    }

    public enum TimeRange {
        LIVE("Live Capture"),
        LAST_HOUR("Last 1 Hour"),
        TODAY("Today"),
        ALL_TIME("All Time / 7 Days");

        private final String label;
        TimeRange(String label) { this.label = label; }
        public String getLabel() { return label; }
        @Override public String toString() { return label; }
    }

    private final File storageFile;
    private final List<HistorySnapshot> snapshots = new ArrayList<>();

    public HistoryService() {
        this(new File(System.getProperty("user.home") + File.separator + ".tracix" + File.separator + "history" + File.separator + "snapshots.json"));
    }

    public HistoryService(File storageFile) {
        this.storageFile = storageFile;
        load();
    }

    public synchronized void recordSnapshot(long totalBytes, int totalPackets, double bytesPerSec,
                                           double packetsPerSec, int hosts, int threats, int score, String topDomain) {
        HistorySnapshot snapshot = new HistorySnapshot(
                System.currentTimeMillis(),
                totalBytes, totalPackets, bytesPerSec, packetsPerSec,
                hosts, threats, score, topDomain
        );
        snapshots.add(snapshot);

        // Keep memory bounded to last 5000 snapshots efficiently (O(1) bulk shift rather than O(n) per item)
        int overflow = snapshots.size() - 5000;
        if (overflow > 0) {
            snapshots.subList(0, overflow).clear();
        }

        if (snapshots.size() % 10 == 0) {
            save();
        }
    }

    public synchronized List<HistorySnapshot> getSnapshots(TimeRange range) {
        long now = System.currentTimeMillis();
        long cutoff = switch (range) {
            case LIVE -> now - 300_000; // Last 5 minutes
            case LAST_HOUR -> now - 3600_000;
            case TODAY -> LocalDate.now().atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli();
            case ALL_TIME -> 0L;
        };

        List<HistorySnapshot> filtered = new ArrayList<>();
        for (HistorySnapshot s : snapshots) {
            if (s.getTimestamp() >= cutoff) {
                filtered.add(s);
            }
        }
        return filtered;
    }

    public synchronized void load() {
        if (!storageFile.exists() || storageFile.length() == 0) return;
        try {
            List<HistorySnapshot> loaded = MAPPER.readValue(storageFile, new TypeReference<List<HistorySnapshot>>() {});
            snapshots.clear();
            snapshots.addAll(loaded);
            logger.info("Loaded {} historical snapshots from {}", snapshots.size(), storageFile.getAbsolutePath());
        } catch (Exception e) {
            logger.error("Failed to load historical snapshots from {}", storageFile.getAbsolutePath(), e);
        }
    }

    public synchronized void save() {
        try {
            File parent = storageFile.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            MAPPER.writeValue(storageFile, new ArrayList<>(snapshots));
            logger.debug("Saved {} historical snapshots to disk", snapshots.size());
        } catch (Exception e) {
            logger.error("Failed to save historical snapshots to {}", storageFile.getAbsolutePath(), e);
        }
    }

    public synchronized List<HistorySnapshot> getAllSnapshots() {
        return new ArrayList<>(snapshots);
    }
}
