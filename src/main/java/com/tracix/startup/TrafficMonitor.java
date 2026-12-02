package com.tracix.startup;

import com.tracix.model.InterfaceInfo;
import javafx.application.Platform;
import javafx.collections.ObservableList;
import org.pcap4j.core.*;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class TrafficMonitor {

    private final Map<String, MonitorWorker> workers = new ConcurrentHashMap<>();

    public synchronized void startMonitoring(ObservableList<InterfaceInfo> interfaces) {
        stopMonitoring();
        if (interfaces == null || interfaces.isEmpty()) return;

        // Prioritize recommended or active non-virtual, non-loopback, non-vpn adapters
        List<InterfaceInfo> candidates = new ArrayList<>();
        for (InterfaceInfo iface : interfaces) {
            if (iface.isUp() 
                    && !"-".equals(iface.getIp()) 
                    && !iface.isVirtual() 
                    && iface.getCategory() != InterfaceInfo.InterfaceCategory.LOOPBACK
                    && iface.getCategory() != InterfaceInfo.InterfaceCategory.VPN) {
                candidates.add(iface);
            }
        }

        // Sort candidates: recommended adapter first
        candidates.sort((a, b) -> Boolean.compare(b.isRecommended(), a.isRecommended()));

        int started = 0;
        for (InterfaceInfo iface : candidates) {
            MonitorWorker worker = new MonitorWorker(iface);
            workers.put(iface.getPcapName(), worker);
            worker.start();
            started++;
            if (started >= 2) break; // Bounded to at most top 2 active physical interfaces (e.g. Wi-Fi / Ethernet)
        }
    }

    public synchronized void stopMonitoring() {
        if (workers.isEmpty()) return;

        // Step 1: Signal all workers to stop immediately in parallel
        for (MonitorWorker worker : workers.values()) {
            worker.stop();
        }

        // Step 2: Await worker termination (each worker cleanly closes its own handle in finally)
        for (MonitorWorker worker : workers.values()) {
            worker.awaitTermination(300);
        }

        // Step 3: Ensure any unclosed handles are closed safely
        for (MonitorWorker worker : workers.values()) {
            worker.closeHandle();
        }

        workers.clear();
    }

    private static class MonitorWorker {
        private final InterfaceInfo iface;
        private final java.util.concurrent.atomic.AtomicBoolean running = new java.util.concurrent.atomic.AtomicBoolean(true);
        private final java.util.concurrent.atomic.AtomicBoolean closed = new java.util.concurrent.atomic.AtomicBoolean(false);
        private volatile PcapHandle handle;
        private Thread thread;

        MonitorWorker(InterfaceInfo iface) {
            this.iface = iface;
        }

        void start() {
            if (!com.tracix.service.NetworkService.isPcapAvailable()) {
                Platform.runLater(() -> iface.setStatusMessage("Driver missing"));
                return;
            }
            thread = new Thread(this::run, "tracix-traffic-monitor-" + iface.getDisplayName());
            thread.setDaemon(true);
            thread.start();
        }

        private void run() {
            PcapHandle h = null;
            try {
                if (!running.get() || closed.get()) return;

                PcapNetworkInterface nif = Pcaps.getDevByName(iface.getPcapName());
                if (nif == null || !running.get() || closed.get()) {
                    if (running.get()) {
                        Platform.runLater(() -> iface.setStatusMessage("Interface unavailable"));
                    }
                    return;
                }

                // Non-promiscuous, small snaplen (128 bytes) with 100ms timeout for telemetry
                h = nif.openLive(128, PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, 100);

                synchronized (this) {
                    if (!running.get() || closed.get()) {
                        try {
                            if (h.isOpen()) h.close();
                        } catch (Exception ignored) {}
                        return;
                    }
                    this.handle = h;
                }

                long upBytes = 0;
                long downBytes = 0;
                int pktCount = 0;

                long totalUpBytes = 0;
                long totalDownBytes = 0;
                long secondsActive = 0;

                double peakUp = 0;
                double peakDown = 0;

                long startTime = System.currentTimeMillis();

                while (running.get() && !Thread.currentThread().isInterrupted() && h.isOpen()) {
                    Packet p;
                    try {
                        p = h.getNextPacket();
                    } catch (Exception e) {
                        break;
                    }

                    if (!running.get()) break;

                    if (p != null) {
                        int len = p.length();
                        pktCount++;
                        boolean isUpload = false;

                        IpV4Packet ip4 = p.get(IpV4Packet.class);
                        if (ip4 != null && ip4.getHeader() != null) {
                            if (ip4.getHeader().getSrcAddr().getHostAddress().equals(iface.getIp())) {
                                isUpload = true;
                            }
                        } else {
                            IpV6Packet ip6 = p.get(IpV6Packet.class);
                            if (ip6 != null && ip6.getHeader() != null) {
                                if (ip6.getHeader().getSrcAddr().toString().contains(iface.getIp())) {
                                    isUpload = true;
                                }
                            }
                        }

                        if (isUpload) {
                            upBytes += len;
                            totalUpBytes += len;
                        } else {
                            downBytes += len;
                            totalDownBytes += len;
                        }
                    }

                    long now = System.currentTimeMillis();
                    if (now - startTime >= 1000) {
                        secondsActive++;
                        final double upMbps = (upBytes * 8.0) / 1_000_000.0;
                        final double downMbps = (downBytes * 8.0) / 1_000_000.0;
                        final double totalMbps = upMbps + downMbps;
                        final int rate = pktCount;

                        if (upMbps > peakUp) peakUp = upMbps;
                        if (downMbps > peakDown) peakDown = downMbps;

                        final double avgUp = (totalUpBytes * 8.0) / 1_000_000.0 / secondsActive;
                        final double avgDown = (totalDownBytes * 8.0) / 1_000_000.0 / secondsActive;
                        final double pUp = peakUp;
                        final double pDown = peakDown;

                        Platform.runLater(() -> {
                            iface.setUpMbps(upMbps);
                            iface.setDownMbps(downMbps);
                            iface.setPacketsPerSecond(rate);
                            iface.setAvgUpMbps(avgUp);
                            iface.setAvgDownMbps(avgDown);
                            iface.setPeakUpMbps(pUp);
                            iface.setPeakDownMbps(pDown);
                            iface.getTrafficHistory().add(totalMbps);
                            if (iface.getTrafficHistory().size() > 30) {
                                iface.getTrafficHistory().remove(0);
                            }
                        });

                        upBytes = 0;
                        downBytes = 0;
                        pktCount = 0;
                        startTime = now;
                    }
                }
            } catch (Throwable t) {
                if (running.get()) {
                    Platform.runLater(() -> iface.setStatusMessage("Interface unavailable"));
                }
            } finally {
                closeHandle();
            }
        }

        void stop() {
            running.set(false);
            PcapHandle h;
            synchronized (this) {
                h = this.handle;
            }
            if (h != null) {
                try {
                    if (h.isOpen()) {
                        h.breakLoop();
                    }
                } catch (Exception ignored) {}
            }
            Thread t = this.thread;
            if (t != null && t.isAlive()) {
                t.interrupt();
            }
        }

        void closeHandle() {
            if (closed.compareAndSet(false, true)) {
                PcapHandle h;
                synchronized (this) {
                    h = this.handle;
                    this.handle = null;
                }
                if (h != null) {
                    try {
                        if (h.isOpen()) {
                            h.close();
                        }
                    } catch (Exception ignored) {}
                }
            }
        }

        void awaitTermination(long timeoutMs) {
            Thread t = this.thread;
            if (t != null && t.isAlive()) {
                try {
                    t.join(timeoutMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }
}