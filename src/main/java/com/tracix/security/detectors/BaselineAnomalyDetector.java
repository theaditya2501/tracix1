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

    public BaselineAnomalyDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getSource() == null || packet.getSource().equals("-")) return;

        String srcIp = packet.getSource();
        int bytes = packet.getLength();
        long now = packet.getTimestamp() != null ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();

        if (trackers.size() >= MAX_TRACKERS && !trackers.containsKey(srcIp)) {
            // Evict inactive host trackers older than 60 seconds
            Iterator<Map.Entry<String, HostTrafficTracker>> it = trackers.entrySet().iterator();
            int toRemove = 50;
            while (it.hasNext() && toRemove > 0) {
                Map.Entry<String, HostTrafficTracker> entry = it.next();
                if (now - entry.getValue().windowStart > 60_000) {
                    it.remove();
                    toRemove--;
                }
            }
            // Fallback: if still full, remove oldest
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

        HostTrafficTracker tracker = trackers.computeIfAbsent(srcIp, k -> new HostTrafficTracker(now));

        synchronized (tracker) {
            tracker.windowBytes += bytes;
            tracker.totalBytes += bytes;

            long elapsed = now - tracker.windowStart;
            if (elapsed >= WINDOW_MS) {
                double currentRateBps = (tracker.windowBytes * 1000.0) / elapsed;

                // Check for baseline volume anomaly spike
                if (tracker.hasBaseline && tracker.windowBytes >= MIN_SPIKE_BYTES) {
                    double ratio = currentRateBps / Math.max(10_000.0, tracker.baselineRateBps);
                    if (ratio >= SPIKE_RATIO && !tracker.alertedThisSpike) {
                        tracker.alertedThisSpike = true;
                        String correlationKey = "TRAFFIC_SPIKE:" + srcIp;
                        threatEngine.addThreat(new Threat(
                                ThreatType.DATA_EXFILTRATION,
                                ThreatLevel.HIGH,
                                srcIp,
                                String.format("Unusual Traffic Spike Detected: Host %s transmitting at %.2f MB/s (Baseline: %.2f KB/s - %.1fx increase, %d MB in 10s)",
                                        srcIp, currentRateBps / (1024 * 1024), tracker.baselineRateBps / 1024, ratio, tracker.windowBytes / (1024 * 1024)),
                                "Investigate active outbound sessions on " + srcIp + " and verify data transfer destination.",
                                correlationKey,
                                packet
                        ));
                        logger.warn("Traffic baseline anomaly for host {}: current={}/s, baseline={}/s",
                                srcIp, (long) currentRateBps, (long) tracker.baselineRateBps);
                    }
                }

                // Update moving average baseline
                if (!tracker.hasBaseline) {
                    tracker.baselineRateBps = currentRateBps;
                    tracker.hasBaseline = true;
                } else {
                    tracker.baselineRateBps = (tracker.baselineRateBps * 0.75) + (currentRateBps * 0.25);
                }

                tracker.windowBytes = 0;
                tracker.windowStart = now;
                tracker.alertedThisSpike = false;
            }
        }
    }

    public void clear() {
        trackers.clear();
    }

    private static class HostTrafficTracker {
        long windowStart;
        long windowBytes = 0;
        long totalBytes = 0;
        double baselineRateBps = 50_000; // 50 KB/s initial default baseline
        boolean hasBaseline = false;
        boolean alertedThisSpike = false;

        HostTrafficTracker(long now) {
            this.windowStart = now;
        }
    }
}
