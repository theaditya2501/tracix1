package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class BaselineAnomalyDetector implements RuleEngine {
    private static final Logger logger = LoggerFactory.getLogger(BaselineAnomalyDetector.class);

    private final ThreatEngine threatEngine;
    private static final int MAX_TRACKERS = 500;
    private final Map<String, HostTrafficTracker> trackers = new ConcurrentHashMap<>();

    private static final long WINDOW_MS = 10_000;         // 10-second evaluation windows
    private static final double SPIKE_RATIO = 5.0;        // 5x baseline spike
    private static final long MIN_SPIKE_BYTES = 5_242_880; // 5 MB transferred rapidly

    private volatile long latestPacketTime = 0L;

    public BaselineAnomalyDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getSource() == null || packet.getSource().equals("-")) return;

        String srcIp = packet.getSource();
        String dstIp = packet.getDestination();
        int bytes = packet.getLength();
        long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();
        if (now > latestPacketTime) latestPacketTime = now;

        boolean srcLocal = com.tracix.utils.NetworkUtils.isLocalIp(srcIp);
        boolean dstLocal = dstIp != null && com.tracix.utils.NetworkUtils.isLocalIp(dstIp);
        // Track uploads from local hosts and downloads to local hosts separately.
        String hostIp = srcLocal ? srcIp : (dstLocal ? dstIp : srcIp);
        boolean isUpload = srcLocal && !dstLocal;

        if (trackers.size() >= MAX_TRACKERS && !trackers.containsKey(hostIp)) {
            long refTime = latestPacketTime > 0 ? latestPacketTime : now;
            Iterator<Map.Entry<String, HostTrafficTracker>> it = trackers.entrySet().iterator();
            int toRemove = 50;
            while (it.hasNext() && toRemove > 0) {
                Map.Entry<String, HostTrafficTracker> entry = it.next();
                if (refTime - entry.getValue().windowStart > 60_000) {
                    it.remove();
                    toRemove--;
                }
            }
            if (trackers.size() >= MAX_TRACKERS) {
                Iterator<String> keyIt = trackers.keySet().iterator();
                int removeFallback = 25;
                while (keyIt.hasNext() && removeFallback > 0) {
                    keyIt.next();
                    keyIt.remove();
                    removeFallback--;
                }
            }
        }

        HostTrafficTracker tracker = trackers.computeIfAbsent(hostIp, k -> new HostTrafficTracker(now));

        synchronized (tracker) {
            if (isUpload) {
                tracker.windowUploadBytes += bytes;
                tracker.totalUploadBytes += bytes;
            } else {
                tracker.windowDownloadBytes += bytes;
                tracker.totalDownloadBytes += bytes;
            }

            long elapsed = now - tracker.windowStart;
            if (elapsed >= WINDOW_MS) {
                double currentUploadRateBps = (tracker.windowUploadBytes * 1000.0) / elapsed;

                // Only report uploads from local hosts as potential data exfiltration
                if (srcLocal && tracker.hasBaseline && tracker.windowUploadBytes >= MIN_SPIKE_BYTES) {
                    double ratio = currentUploadRateBps / Math.max(10_000.0, tracker.baselineUploadRateBps);
                    if (ratio >= SPIKE_RATIO && !tracker.alertedThisSpike) {
                        tracker.alertedThisSpike = true;
                        String correlationKey = "TRAFFIC_SPIKE:" + hostIp;
                        threatEngine.addThreat(new Threat(
                                ThreatType.DATA_EXFILTRATION,
                                ThreatLevel.HIGH,
                                hostIp,
                                String.format("Unusual Outbound Upload Spike Detected: Host %s uploading at %.2f MB/s (Baseline: %.2f KB/s - %.1fx increase, %d MB in 10s)",
                                        hostIp, currentUploadRateBps / (1024 * 1024), tracker.baselineUploadRateBps / 1024, ratio, tracker.windowUploadBytes / (1024 * 1024)),
                                "Investigate active outbound sessions on " + hostIp + " and verify data transfer destination.",
                                correlationKey,
                                packet
                        ));
                        logger.warn("Traffic baseline anomaly for host {}: upload={}/s, baseline={}/s",
                                hostIp, (long) currentUploadRateBps, (long) tracker.baselineUploadRateBps);
                    }
                }

                // Update moving average upload baseline
                if (!tracker.hasBaseline) {
                    tracker.baselineUploadRateBps = currentUploadRateBps;
                    tracker.hasBaseline = true;
                } else {
                    tracker.baselineUploadRateBps = (tracker.baselineUploadRateBps * 0.75) + (currentUploadRateBps * 0.25);
                }

                tracker.windowUploadBytes = 0;
                tracker.windowDownloadBytes = 0;
                tracker.windowStart = now;
                tracker.alertedThisSpike = false;
            }
        }
    }

    public void clear() {
        trackers.clear();
        latestPacketTime = 0L;
    }

    private static class HostTrafficTracker {
        long windowStart;
        long windowUploadBytes = 0;
        long windowDownloadBytes = 0;
        long totalUploadBytes = 0;
        long totalDownloadBytes = 0;
        double baselineUploadRateBps = 50_000; // 50 KB/s initial default baseline
        boolean hasBaseline = false;
        boolean alertedThisSpike = false;

        HostTrafficTracker(long now) {
            this.windowStart = now;
        }
    }
}
