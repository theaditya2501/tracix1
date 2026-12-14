package com.tracix.service;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapStat;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

public class CaptureService {
    private static final Logger logger = LoggerFactory.getLogger(CaptureService.class);
    // Give Npcap/libpcap room to absorb short bursts while the lossless
    // application queue applies backpressure to the capture thread.
    private static final int NATIVE_CAPTURE_BUFFER_BYTES = 32 * 1024 * 1024;

    private volatile boolean capturing = false;
    private volatile boolean paused = false;
    private final java.util.concurrent.atomic.AtomicBoolean handleClosed = new java.util.concurrent.atomic.AtomicBoolean(true);
    private final java.util.concurrent.atomic.AtomicLong nativeDroppedPackets = new java.util.concurrent.atomic.AtomicLong(0);
    private final java.util.concurrent.atomic.AtomicLong pausedDiscarded = new java.util.concurrent.atomic.AtomicLong(0);
    private static final int MAX_CONSECUTIVE_READ_ERRORS = 50;
    // Most recent pause window, by capture time. pausedUntil == null while paused.
    private volatile java.time.Instant pausedFrom;
    private volatile java.time.Instant pausedUntil;

    /** True when a packet captured at {@code timestamp} falls inside the pause window. */
    boolean isInPausedInterval(java.time.Instant timestamp) {
        java.time.Instant from = pausedFrom;
        if (from == null || timestamp == null || timestamp.isBefore(from)) return false;
        java.time.Instant until = pausedUntil;
        return until == null || timestamp.isBefore(until);
    }
    private volatile PcapHandle handle;
    private Thread captureThread;
    private volatile Thread lastCaptureThread;
    private CaptureMode captureMode = CaptureMode.STANDARD; // Item 8

    public synchronized void setCaptureMode(CaptureMode mode) {
        if (mode != null && !capturing) {
            this.captureMode = mode;
            logger.info("Capture mode configured to: {}", mode);
        }
    }

    public CaptureMode getCaptureMode() {
        return captureMode;
    }

    public synchronized boolean startCapture(com.tracix.model.InterfaceInfo selectedInterface, PacketListener listener) {
        return startCapture(selectedInterface, listener, null);
    }

    public synchronized boolean startCapture(com.tracix.model.InterfaceInfo selectedInterface, PacketListener listener, java.util.function.Consumer<String> onError) {
        if (selectedInterface == null) {
            String msg = "No network interface was specified.";
            logger.error("Capture Error: {}", msg);
            if (onError != null) onError.accept(msg);
            return false;
        }
        return startCaptureInternal(selectedInterface, null, listener, onError);
    }

    public synchronized boolean startCapture(String selectedInterface, PacketListener listener) {
        return startCapture(selectedInterface, listener, null);
    }

    public synchronized boolean startCapture(String selectedInterface, PacketListener listener, java.util.function.Consumer<String> onError) {
        if (selectedInterface == null || selectedInterface.isBlank()) {
            String msg = "No network interface was specified.";
            logger.error("Capture Error: {}", msg);
            if (onError != null) onError.accept(msg);
            return false;
        }
        return startCaptureInternal(null, selectedInterface, listener, onError);
    }

    private synchronized boolean startCaptureInternal(
            com.tracix.model.InterfaceInfo interfaceInfo,
            String interfaceIdentifier,
            PacketListener listener,
            java.util.function.Consumer<String> onError
    ) {
        if (capturing) {
            logger.warn("Capture start requested while capture is already active.");
            return false;
        }

        Thread prevThread = lastCaptureThread != null ? lastCaptureThread : captureThread;
        if (prevThread != null && prevThread.isAlive()) {
            try {
                prevThread.join(3000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (prevThread.isAlive()) {
                String msg = "Previous capture is still shutting down. Please try again in a moment.";
                logger.warn("Capture start refused: {}", msg);
                if (onError != null) onError.accept(msg);
                return false;
            }
        }

        capturing = true;
        paused = false;
        nativeDroppedPackets.set(0);
        pausedDiscarded.set(0);
        pausedFrom = null;
        pausedUntil = null;
        handleClosed.set(false);

        captureThread = new Thread(() -> {
            try {
                if (!NetworkService.isPcapAvailable()) {
                    boolean isWin = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
                    String msg = isWin
                            ? "Network interface unavailable: Npcap packet capture driver is not installed on this system. Live capture requires Npcap (https://npcap.com)."
                            : "Network interface unavailable: libpcap is not available or cannot be loaded on this system. Install libpcap and ensure packet capture permissions are configured.";
                    logger.error("Capture Error: {}", msg);
                    capturing = false;
                    if (onError != null) onError.accept(msg);
                    return;
                }

                List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
                PcapNetworkInterface selectedDevice = null;

                if (devices != null) {
                    if (interfaceInfo != null) {
                        // 1. Match by stable InterfaceInfo
                        // Priority A: Exact Pcap name (\Device\NPF_{GUID})
                        for (PcapNetworkInterface dev : devices) {
                            if (dev.getName().equalsIgnoreCase(interfaceInfo.getPcapName())) {
                                selectedDevice = dev;
                                break;
                            }
                        }
                        // Priority B: matchesDevice (MAC, description, IP)
                        if (selectedDevice == null) {
                            for (PcapNetworkInterface dev : devices) {
                                if (interfaceInfo.matchesDevice(dev)) {
                                selectedDevice = dev;
                                break;
                            }
                        }
                    }
                }

                if (selectedDevice == null && interfaceIdentifier != null) {
                    // 2. Match by String identifier (pcap name, exact description, or category keyword)
                    String target = interfaceIdentifier.trim();
                    for (PcapNetworkInterface dev : devices) {
                        if (dev.getName().equalsIgnoreCase(target)) {
                            selectedDevice = dev;
                            break;
                        }
                        String desc = dev.getDescription();
                        if (desc != null && desc.equalsIgnoreCase(target)) {
                            selectedDevice = dev;
                            break;
                        }
                    }

                    // Substring or category fallback (e.g. "Wi-Fi" matching "Intel Wi-Fi 6E...")
                    if (selectedDevice == null) {
                        String targetLower = target.toLowerCase(java.util.Locale.ROOT);
                        for (PcapNetworkInterface dev : devices) {
                            String desc = dev.getDescription();
                            if (desc != null) {
                                String descLower = desc.toLowerCase(java.util.Locale.ROOT);
                                if (targetLower.contains("wi-fi") || targetLower.contains("wireless") || targetLower.contains("wlan")) {
                                    if (descLower.contains("wi-fi") || descLower.contains("wireless") || descLower.contains("802.11") || descLower.contains("wlan")) {
                                        selectedDevice = dev;
                                        break;
                                    }
                                } else if (targetLower.contains("ethernet") || targetLower.contains("eth") || targetLower.contains("lan")) {
                                    if (descLower.contains("ethernet") || descLower.contains("gbe") || descLower.contains("gigabit") || descLower.contains("realtek")) {
                                        selectedDevice = dev;
                                        break;
                                    }
                                } else if (descLower.contains(targetLower)) {
                                    selectedDevice = dev;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if (selectedDevice == null) {
                String ifaceDesc = interfaceInfo != null ? interfaceInfo.getDisplayName() : interfaceIdentifier;
                String msg = "Network interface unavailable: The selected network adapter is no longer available or was disconnected.";
                logger.error("Capture Error: Adapter '{}' not found in Npcap device list.", ifaceDesc);
                capturing = false;
                if (onError != null) onError.accept(msg);
                return;
            }

            PcapHandle h = new PcapHandle.Builder(selectedDevice.getName())
                    .snaplen(65_536)
                    .promiscuousMode(captureMode.getPcapMode())
                    .timeoutMillis(50)
                    .bufferSize(NATIVE_CAPTURE_BUFFER_BYTES)
                    .build();
            synchronized (this) {
                if (!capturing) {
                    try {
                        if (h.isOpen()) h.close();
                    } catch (Exception ignored) {}
                    return;
                }
                this.handle = h;
            }

            String devDesc = selectedDevice.getDescription() != null ? selectedDevice.getDescription() : selectedDevice.getName();
            logger.info("Capture started on '{}' [{}] in Mode: {}", devDesc, selectedDevice.getName(), captureMode);

            final PcapHandle loopHandle = h;
            int consecutiveReadErrors = 0;
            while (capturing && loopHandle.isOpen()) {
                Packet packet;
                try {
                    packet = loopHandle.getNextPacket();
                    consecutiveReadErrors = 0;
                } catch (org.pcap4j.core.NotOpenException closed) {
                    break; // handle closed: normal shutdown path
                } catch (Exception e) {
                    if (!capturing) break; // Clean shutdown
                    // One bad read must not silently end the whole capture.
                    if (++consecutiveReadErrors >= MAX_CONSECUTIVE_READ_ERRORS) {
                        throw new IllegalStateException("Packet capture failed repeatedly: " + e.getMessage(), e);
                    }
                    logger.debug("Packet read exception during capture (continuing): {}", e.getMessage());
                    continue;
                }

                if (packet == null || !capturing) continue;
                java.sql.Timestamp ts = loopHandle.getTimestamp();
                java.time.Instant timestamp = ts != null ? ts.toInstant() : java.time.Instant.now();
                // Pause is judged by when the packet was captured, not when it is
                // read: the driver hands packets over in batches, so packets
                // captured just before Pause can be read just after it.
                if (isInPausedInterval(timestamp)) {
                    pausedDiscarded.incrementAndGet();
                } else {
                    listener.onPacketCaptured(packet, timestamp);
                }
            }

        } catch (Throwable e) {
            if (capturing) {
                String rawMsg = e.getMessage() != null && !e.getMessage().isBlank()
                        ? e.getMessage()
                        : e.getClass().getSimpleName();
                String userMsg;
                String lower = rawMsg.toLowerCase(java.util.Locale.ROOT);
                boolean isWin = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
                if (lower.contains("permission") || lower.contains("access") || lower.contains("operation not permitted")) {
                    userMsg = isWin
                            ? "Permission denied opening network interface. Elevated Administrator privileges may be required to access Npcap."
                            : "Permission denied opening network interface. Grant capture capabilities (e.g. CAP_NET_RAW/CAP_NET_ADMIN) or run with libpcap capture permissions.";
                } else if (lower.contains("pcap") || lower.contains("wpcap") || e instanceof LinkageError) {
                    userMsg = isWin
                            ? "Network interface unavailable: Packet capture driver error (wpcap). Verify Npcap is installed with WinPcap compatibility."
                            : "Network interface unavailable: libpcap packet capture error (" + rawMsg + "). Verify libpcap is installed and capture permissions are granted.";
                } else {
                    userMsg = "Unable to start capture: " + rawMsg;
                }
                logger.error("Unexpected error in packet capture loop: {}", rawMsg, e);
                if (onError != null) onError.accept(userMsg);
            }
        } finally {
            closeHandle();
            if (Thread.currentThread() == captureThread) {
                capturing = false;
            }
            logger.info("Capture loop terminated cleanly.");
        }

    }, "tracix-packet-capture");

        lastCaptureThread = captureThread;
        captureThread.setDaemon(true);
        captureThread.start();
        return true;
    }

    // Item 9: Robust capture shutdown preventing native handle blocking
    public void stopCapture() {
        Thread threadToJoin;
        synchronized (this) {
            if (!capturing && handleClosed.get()) {
                return;
            }
            logger.info("Stopping capture requested...");
            capturing = false;
            paused = false;

            PcapHandle h = this.handle;
            if (h != null) {
                try {
                    if (h.isOpen()) {
                        h.breakLoop();
                    }
                } catch (Exception e) {
                    logger.debug("Exception on handle.breakLoop(): {}", e.getMessage());
                }
            }

            threadToJoin = this.captureThread;
            this.captureThread = null;
        }

        if (threadToJoin != null && threadToJoin != Thread.currentThread()) {
            threadToJoin.interrupt();
            try {
                threadToJoin.join(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        closeHandle();

        logger.info("Capture successfully stopped.");
    }

    public void pauseCapture() {
        pausedFrom = java.time.Instant.now();
        pausedUntil = null;
        paused = true;
        logger.debug("Capture paused.");
    }

    public void resumeCapture() {
        pausedUntil = java.time.Instant.now();
        paused = false;
        logger.debug("Capture resumed.");
    }

    public boolean isCapturing() {
        return capturing;
    }

    public boolean isPaused() {
        return paused;
    }

    /**
     * Packets read from the interface while paused. Pause intentionally discards
     * them (they are neither archived nor analysed); this makes the gap visible.
     */
    public long getPausedDiscardCount() {
        return pausedDiscarded.get();
    }

    public void resetPausedDiscardCount() {
        pausedDiscarded.set(0);
    }

    /** Returns packet loss reported by the native capture driver/interface. */
    public long getDroppedPacketCount() {
        PcapHandle currentHandle;
        synchronized (this) {
            currentHandle = handle;
        }
        if (currentHandle != null && currentHandle.isOpen()) {
            try {
                PcapStat stats = currentHandle.getStats();
                long dropped = Math.max(0, stats.getNumPacketsDropped())
                        + Math.max(0, stats.getNumPacketsDroppedByIf());
                nativeDroppedPackets.accumulateAndGet(dropped, Math::max);
            } catch (Exception error) {
                logger.debug("Capture drop statistics unavailable: {}", error.getMessage());
            }
        }
        return nativeDroppedPackets.get();
    }

    private void closeHandle() {
        if (handleClosed.compareAndSet(false, true)) {
            PcapHandle h;
            synchronized (this) {
                h = this.handle;
                this.handle = null;
            }
            if (h != null) {
                try {
                    if (h.isOpen()) {
                        try {
                            PcapStat stats = h.getStats();
                            long dropped = Math.max(0, stats.getNumPacketsDropped())
                                    + Math.max(0, stats.getNumPacketsDroppedByIf());
                            nativeDroppedPackets.accumulateAndGet(dropped, Math::max);
                        } catch (Exception error) {
                            logger.debug("Final capture drop statistics unavailable: {}", error.getMessage());
                        }
                        h.close();
                    }
                } catch (Exception e) {
                    logger.debug("Error closing PcapHandle: {}", e.getMessage());
                }
            }
        }
    }
}
