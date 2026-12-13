package com.tracix.controller;

import com.tracix.ai.AIEngine;
import com.tracix.ai.ConfigLoader;
import com.tracix.ai.engine.DashboardInsightEngine;
import com.tracix.ai.engine.HostInsightEngine;
import com.tracix.ai.engine.ReportInsightEngine;
import com.tracix.ai.engine.SecurityInsightEngine;
import com.tracix.ai.engine.AIOSIdentifier;
import com.tracix.service.ActiveDiscoveryService;
import com.tracix.service.ActiveOsScanService;
import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.Session;
import com.tracix.analytics.TimelineEvent;
import com.tracix.model.CapturedPacket;
import com.tracix.model.InterfaceInfo;
import com.tracix.parser.PacketParser;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.SecurityService;
import com.tracix.security.Threat;
import com.tracix.security.ThreatStatus;
import com.tracix.security.WhitelistManager;
import com.tracix.service.CaptureMode;
import com.tracix.service.CaptureService;
import com.tracix.service.ExportService;
import com.tracix.service.NetworkService;
import com.tracix.service.PacketListener;
import com.tracix.service.PcapReplayService;
import com.tracix.service.SessionPacketArchive;
import com.tracix.statistics.StatisticsService;
import com.tracix.ui.StatusBarView;
import javafx.animation.Animation;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.collections.ObservableList;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.util.Duration;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.stream.Collectors;

public class DashboardController {
    private static final Logger logger = LoggerFactory.getLogger(DashboardController.class);

    private final NetworkService networkService = new NetworkService();
    private final CaptureService captureService = new CaptureService();
    private final StatisticsService statisticsService = new StatisticsService();
    private final AnalyticsService analyticsService = new AnalyticsService();
    private final SecurityService securityService = new SecurityService();
    private final SessionPacketArchive sessionPacketArchive = new SessionPacketArchive();
    private final AIEngine aiEngine;

    private final AtomicInteger packetCount = new AtomicInteger(0);
    private InterfaceInfo activeInterfaceInfo = null;
    private long captureStartTime = 0;
    private volatile CaptureState captureState = CaptureState.IDLE;

    private enum CaptureState {
        IDLE,
        CAPTURING,
        PAUSED,
        STOPPED,
        ERROR
    }

    // Raw packets are persisted before entering this bounded analysis queue.
    // Producers wait for capacity instead of discarding packets, keeping the
    // analytics/security stream complete without allowing unbounded heap use.
    private record CapturedFrame(Packet packet, Instant timestamp) {}
    private final BlockingQueue<CapturedFrame> captureQueue = new ArrayBlockingQueue<>(20_000);
    private final AtomicLong droppedByBackpressure = new AtomicLong(0);
    private final AtomicLong capturedAtSource = new AtomicLong(0);
    private volatile boolean captureProcessorRunning = true;
    private final Object pipelineLock = new Object();

    // Managed Executor Pools (Daemon Workers)
    private final ExecutorService processorExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "tracix-packet-processor");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService ioExecutor = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "tracix-io-worker");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService aiExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "tracix-ai-worker");
        t.setDaemon(true);
        return t;
    });
    private final ScheduledExecutorService discoveryScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "tracix-automatic-device-discovery");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, Long> automaticScanTimes = new ConcurrentHashMap<>();
    private final AtomicInteger automaticDiscoveryCycles = new AtomicInteger();
    private volatile ScheduledFuture<?> automaticDiscoveryTask;

    // Bounded UI Ring Buffer Limit & AI Gatekeeping
    // ~10 s of 10k pkt/s traffic. Rows are compact (raw bytes only).
    private final BlockingQueue<CapturedPacket> uiPacketBuffer = new ArrayBlockingQueue<>(100_000);
    private static final int UI_MAX_ROWS_PER_TICK = 20_000;
    private int suspendedTicks; // JavaFX thread only
    private final AtomicLong omittedFromLiveView = new AtomicLong(0);
    private final AtomicBoolean aiRequestInProgress = new AtomicBoolean(false);
    private volatile boolean uiSuspended;
    private Timeline uiBatchTimeline;
    private ObservableList<CapturedPacket> boundPacketList;
    private volatile File importedPcapFile;
    private volatile boolean clearedSinceCapture;
    private volatile List<Connection> activeConnsSnapshot = null;
    private long connsSnapshotAtNanos; // guarded by pipelineLock

    public DashboardController() {
        this.aiEngine = new AIEngine();
        configureExternalAi();
        // One long-lived consumer avoids stop/start races that could otherwise
        // abandon packets queued at the end of a capture session.
        processorExecutor.submit(this::runPacketProcessor);
    }

    private void configureExternalAi() {
        this.aiEngine.disable();
        String keys = ConfigLoader.getGroqKeys();
        String model = ConfigLoader.getGroqModel();
        if (ConfigLoader.isExternalAiEnabled() && keys != null && !keys.trim().isEmpty()) {
            List<String> keyList = Arrays.stream(keys.split(",")).map(String::trim).filter(k -> !k.isEmpty()).toList();
            this.aiEngine.configureGroq(keyList, model);
        }
    }

    public void setCaptureMode(CaptureMode mode) {
        captureService.setCaptureMode(mode);
    }

    public CaptureMode getCaptureMode() {
        return captureService.getCaptureMode();
    }

    public void startCapture(
            InterfaceInfo selectedInterface,
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            Button startButton, Button stopButton, Button pauseButton, Button resumeButton,
            ObservableList<CapturedPacket> packetList
    ) {
        if (selectedInterface == null) {
            captureState = CaptureState.ERROR;
            setCaptureState(toolbarStatusLabel, statusBar, "No Interface", "#cc8800");
            return;
        }

        activeInterfaceInfo = selectedInterface;
        analyticsService.setGatewayIp(null);
        ioExecutor.submit(() -> {
            String gatewayIp = NetworkService.getDefaultGatewayIp();
            if (com.tracix.utils.NetworkUtils.isDirectlyConnectedHost(gatewayIp, selectedInterface.getIp())) {
                analyticsService.setGatewayIp(gatewayIp);
            }
        });
        captureStartTime = System.currentTimeMillis();
        this.boundPacketList = packetList;
        this.importedPcapFile = null;
        this.clearedSinceCapture = false;
        captureState = CaptureState.CAPTURING;

        startUiBatching(packetList);

        sessionPacketArchive.start();

        boolean started = captureService.startCapture(
                selectedInterface,
                new PacketListener() {
                    @Override
                    public void onPacketCaptured(Packet packet) {
                        onPacketCaptured(packet, Instant.now());
                    }

                    @Override
                    public void onPacketCaptured(Packet packet, Instant timestamp) {
                        Instant capturedAt = timestamp != null ? timestamp : Instant.now();
                        capturedAtSource.incrementAndGet();
                        sessionPacketArchive.append(packet, capturedAt);
                        // Apply bounded backpressure instead of dropping analysis packets.
                        // The timed wait also lets application shutdown release this callback.
                        CapturedFrame frame = new CapturedFrame(packet, capturedAt);
                        boolean queued = false;
                        try {
                            while (captureProcessorRunning
                                    && !(queued = captureQueue.offer(frame, 100, TimeUnit.MILLISECONDS))) {
                                // Wait until the processor makes room.
                            }
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                        }
                        if (!queued) {
                            // Only reachable on shutdown/interrupt: the frame is in the
                            // PCAP archive but never reached analysis. Report it.
                            droppedByBackpressure.incrementAndGet();
                        }
                    }
                },
                errorMsg -> {
                    stopAutomaticDiscovery();
                    sessionPacketArchive.close();
                    captureState = CaptureState.ERROR;
                    Platform.runLater(() -> {
                        setCaptureState(toolbarStatusLabel, statusBar, "Unable to start capture", "#EF4444");
                        setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, false, false);
                        showExportNotice("Capture Initialization Error", "Unable to start capture on " + selectedInterface.getDisplayName() + ":\n\n" + errorMsg);
                    });
                }
        );

        if (started) {
            captureState = CaptureState.CAPTURING;
            setCaptureState(toolbarStatusLabel, statusBar, "Capturing", "#22C55E");
            setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, true, false);
            if (ConfigLoader.isActiveDiscoveryEnabled()) {
                startAutomaticDiscovery();
            }
        } else {
            stopAutomaticDiscovery();
            sessionPacketArchive.close();
            captureState = CaptureState.ERROR;
            setCaptureState(toolbarStatusLabel, statusBar, "Unable to start capture", "#EF4444");
            setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, false, false);
        }
    }

    // Dedicated background consumer loop for packet processing
    private void runPacketProcessor() {
        while (captureProcessorRunning || !captureQueue.isEmpty()) {
            try {
                CapturedFrame frame = captureQueue.poll(200, TimeUnit.MILLISECONDS);
                if (frame != null) {
                    processPacket(frame.packet(), frame.timestamp());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                logger.debug("Packet processing error: {}", e.getMessage());
            }
        }
    }

    // Process packet in background worker thread and queue for UI batching
    public void processPacket(Packet packet) {
        processPacket(packet, Instant.now());
    }

    public void processPacket(Packet packet, Instant timestamp) {
        // Analytics, statistics and detectors are fed by the processor thread and
        // by PCAP import, and reset from the JavaFX thread. Serialising on one
        // lock keeps a clear() from interleaving with a half-processed packet.
        synchronized (pipelineLock) {
            processPacketLocked(packet, timestamp);
        }
    }

    private void processPacketLocked(Packet packet, Instant timestamp) {
        Instant capturedAt = timestamp != null ? timestamp : Instant.now();
        int count = packetCount.incrementAndGet();
        String time = LocalTime.ofInstant(capturedAt, ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        CapturedPacket capturedPacket = new CapturedPacket(
                count, time,
                PacketParser.getSource(packet), PacketParser.getSourcePort(packet),
                PacketParser.getDestination(packet), PacketParser.getDestinationPort(packet),
                PacketParser.getProtocol(packet), PacketParser.getInfo(packet),
                packet.length(), packet, capturedAt
        );

        // Immediate background processing for analytics, stats, and security
        statisticsService.addPacket(capturedPacket);
        analyticsService.processPacket(capturedPacket);

        // Only the time-based sweeps (beaconing, exfiltration) read this list,
        // so copy the connection table twice a second rather than per N packets.
        long nowNanos = System.nanoTime();
        if (activeConnsSnapshot == null || nowNanos - connsSnapshotAtNanos >= 500_000_000L) {
            activeConnsSnapshot = analyticsService.getActiveConnections();
            connsSnapshotAtNanos = nowNanos;
        }
        securityService.processPacket(capturedPacket, activeConnsSnapshot);

        // Analysis is done: keep only the raw frame bytes for the table. The
        // parsed object graph is rebuilt on demand (details, hex, export).
        capturedPacket.compact();

        // The UI queue is sized for several seconds of heavy traffic; rows are
        // only dropped here if the JavaFX thread is stalled for that long. The
        // complete stream is on disk and drops are shown in the counter tooltip.
        if (!uiPacketBuffer.offer(capturedPacket)) {
            uiPacketBuffer.poll();
            omittedFromLiveView.incrementAndGet();
            uiPacketBuffer.offer(capturedPacket);
        }
    }

    // Smooth UI update batcher. The capture/analysis pipeline remains lossless;
    // this timer only controls how much work is handed to the JavaFX thread.
    private void startUiBatching(ObservableList<CapturedPacket> packetList) {
        if (uiBatchTimeline != null) {
            uiBatchTimeline.stop();
        }
        uiBatchTimeline = new Timeline(new KeyFrame(Duration.millis(250), e -> flushUiBatch(packetList)));
        uiBatchTimeline.setCycleCount(Animation.INDEFINITE);
        uiBatchTimeline.play();
    }

    // Add batched packets with an optional operator-selected history limit.
    private void flushUiBatch(ObservableList<CapturedPacket> packetList) {
        if (packetList == null || uiPacketBuffer.isEmpty()) return;

        // While minimized nothing is rendered, so batch less often (~2 s) but
        // keep every packet: the table is complete when the window is restored.
        if (uiSuspended && (++suspendedTicks % 8) != 0
                && uiPacketBuffer.remainingCapacity() > UI_MAX_ROWS_PER_TICK) {
            return;
        }

        // Every packet is shown: drain the queue in one bulk add per tick (a
        // single list-change event), capped so one tick can't freeze the UI.
        // Anything left over is picked up on the next tick.
        List<CapturedPacket> batch = new ArrayList<>(Math.min(uiPacketBuffer.size(), UI_MAX_ROWS_PER_TICK));
        uiPacketBuffer.drainTo(batch, UI_MAX_ROWS_PER_TICK);

        if (!batch.isEmpty()) {
            int maxLimit = ConfigLoader.getMaxPacketsInUi();
            if (maxLimit > 0) {
                if (batch.size() > maxLimit) {
                    omittedFromLiveView.addAndGet(batch.size() - maxLimit);
                    batch = batch.subList(batch.size() - maxLimit, batch.size());
                }
                int currentSize = packetList.size();
                int overflow = (currentSize + batch.size()) - maxLimit;
                if (overflow > 0) {
                    int removeCount = Math.min(overflow, currentSize);
                    packetList.remove(0, removeCount);
                }
            }
            packetList.addAll(batch);
        }
    }

    /**
     * Reduces presentation work while the window is minimized. Capture,
     * analysis and the packet table all stay complete.
     */
    public void setUiSuspended(boolean suspended) {
        uiSuspended = suspended;
    }

    public void importPcap(File file, Label toolbarStatusLabel, StatusBarView statusBar, Button startButton, Button stopButton, Button pauseButton, Button resumeButton, ObservableList<CapturedPacket> packetList) {
        if (file == null) return;

        if (captureService.isCapturing()) {
            stopCapture(toolbarStatusLabel, statusBar, startButton, stopButton, pauseButton, resumeButton);
        }

        clearPackets(packetList, () -> {});
        this.importedPcapFile = file;
        this.clearedSinceCapture = false;
        this.boundPacketList = packetList;
        startUiBatching(packetList);

        setCaptureState(toolbarStatusLabel, statusBar, "Importing PCAP...", "#3B82F6");

        ioExecutor.submit(() -> {
            try {
                PcapReplayService.replay(file, this::processPacket);
                Platform.runLater(() -> {
                    flushUiBatch(packetList);
                    setCaptureState(toolbarStatusLabel, statusBar, "PCAP Loaded", "#22C55E");
                });
            } catch (Throwable e) {
                logger.error("Failed to import PCAP: {}", file.getAbsolutePath(), e);
                Platform.runLater(() -> {
                    setCaptureState(toolbarStatusLabel, statusBar, "Import Failed", "#EF4444");
                });
            }
        });
    }

    public void stopCapture(Label toolbarStatusLabel, StatusBarView statusBar, Button startButton, Button stopButton, Button pauseButton, Button resumeButton) {
        stopAutomaticDiscovery();
        captureService.stopCapture();
        // Allow queued packets to drain through the processor before closing archive / final UI flush
        long drainDeadline = System.currentTimeMillis() + 1_000L;
        while (!captureQueue.isEmpty() && System.currentTimeMillis() < drainDeadline) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        sessionPacketArchive.close();
        captureStartTime = 0;
        captureState = CaptureState.STOPPED;

        if (uiBatchTimeline != null) {
            uiBatchTimeline.stop();
        }
        if (boundPacketList != null) {
            flushUiBatch(boundPacketList);
        }

        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Stopped", "#EF4444");
            setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, false, false);
        });
    }

    public void pauseCapture(Label toolbarStatusLabel, StatusBarView statusBar, Button pauseButton, Button resumeButton) {
        if (!captureService.isCapturing() || captureService.isPaused()) return;
        captureService.pauseCapture();
        captureState = CaptureState.PAUSED;
        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Paused", "#F59E0B");
            pauseButton.setDisable(true);
            resumeButton.setDisable(false);
        });
    }

    public void resumeCapture(Label toolbarStatusLabel, StatusBarView statusBar, Button pauseButton, Button resumeButton) {
        if (!captureService.isCapturing() || !captureService.isPaused()) return;
        captureService.resumeCapture();
        captureState = CaptureState.CAPTURING;
        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Capturing", "#22C55E");
            pauseButton.setDisable(false);
            resumeButton.setDisable(true);
        });
    }

    public void clearPackets(ObservableList<CapturedPacket> packetList, Runnable clearSelectionViews) {
        capturedAtSource.set(0);
        droppedByBackpressure.set(0);
        omittedFromLiveView.set(0);
        importedPcapFile = null;
        clearedSinceCapture = true;
        captureService.resetPausedDiscardCount();
        if (captureService.isCapturing()) {
            captureState = captureService.isPaused() ? CaptureState.PAUSED : CaptureState.CAPTURING;
        } else {
            captureStartTime = 0;
            captureState = CaptureState.IDLE;
        }
        synchronized (pipelineLock) {
            // Discard frames still waiting for analysis (they remain in the PCAP
            // archive) so they cannot leak into the cleared view or an import.
            captureQueue.clear();
            packetCount.set(0);
            activeConnsSnapshot = null;
            uiPacketBuffer.clear();
            statisticsService.reset();
            analyticsService.clear();
            securityService.clear();
        }
        packetList.clear();
        Platform.runLater(clearSelectionViews);
    }

    public void refreshStatusBar(StatusBarView statusBar) {
        statusBar.updateMetrics(
                captureService.isCapturing(), getRunningTimeSeconds(),
                Math.toIntExact(Math.min(Integer.MAX_VALUE, getCapturedPacketCount())),
                Math.toIntExact(Math.min(Integer.MAX_VALUE, getDroppedPacketCount())),
                activeInterfaceInfo != null ? activeInterfaceInfo.getDisplayName() : "Offline PCAP",
                activeInterfaceInfo != null ? activeInterfaceInfo.getIp() : "N/A",
                activeInterfaceInfo != null ? activeInterfaceInfo.getLinkSpeedMbps() + " Mbps" : "N/A",
                activeInterfaceInfo != null ? String.valueOf(activeInterfaceInfo.getMtu()) : "N/A"
        );
        com.tracix.model.WifiInfo wifi = com.tracix.service.WifiService.getCurrentWifiInfo();
        if (wifi.isConnected()) {
            statusBar.updateWifiSignal(String.format("WIFI: %s (%d%%)", wifi.getSsid(), wifi.getSignalPercent()));
        } else {
            statusBar.updateWifiSignal("WIFI: N/A");
        }
    }

    public long getRunningTimeSeconds() {
        if (captureStartTime > 0 && captureService.isCapturing()) {
            return (System.currentTimeMillis() - captureStartTime) / 1000;
        }
        return 0;
    }

    public boolean isCapturing() { return captureService.isCapturing(); }
    public int getTotalPackets() { return statisticsService != null ? statisticsService.getTotalPackets() : 0; }
    public long getCapturedPacketCount() {
        return Math.max(capturedAtSource.get(), getTotalPackets());
    }
    public long getQueuedPacketCount() {
        return (long) captureQueue.size() + uiPacketBuffer.size();
    }
    public long getDroppedPacketCount() {
        return getProcessingDroppedPacketCount() + getDriverDroppedPacketCount();
    }
    public long getProcessingDroppedPacketCount() {
        return droppedByBackpressure.get();
    }
    public long getDriverDroppedPacketCount() {
        return captureService.getDroppedPacketCount();
    }
    /** Packets the driver delivered while capture was paused (deliberately not archived or analysed). */
    public long getPausedDiscardedPacketCount() {
        return captureService.getPausedDiscardCount();
    }
    public long getOmittedFromLiveViewCount() {
        return omittedFromLiveView.get();
    }
    public long getArchivedPacketCount() {
        return sessionPacketArchive.getStoredPackets();
    }
    public long getArchiveWriteFailures() {
        return sessionPacketArchive.getWriteFailures();
    }
    public String getSessionArchivePath() {
        Path path = sessionPacketArchive.getSessionFile();
        return path != null ? path.toAbsolutePath().toString() : "Archive unavailable";
    }

    public List<Connection> getActiveConnections() { return analyticsService.getActiveConnections(); }
    public List<HostStat> getActiveHosts() { return analyticsService.getActiveHosts(); }
    public long getDeviceAttributedPacketCount() { return analyticsService.getDeviceAttributedPacketCount(); }
    public List<Session> getActiveSessions() { return analyticsService.getActiveSessions(); }
    public List<DomainStat> getTopDomains() { return analyticsService.getTopDomains(); }
    public List<TimelineEvent> getTimelineForHost(String ip) { return analyticsService.getTimelineForHost(ip); }
    public String getDomainForIp(String ip) { return analyticsService.getDomainForIp(ip); }

    public List<Threat> getActiveThreats() { return securityService.getActiveThreats(); }
    public SecurityRiskReport getRiskReport() { return securityService.getRiskReport(); }
    public void resolveThreat(Threat threat) { securityService.resolveThreat(threat); }
    public void setThreatStatus(Threat threat, ThreatStatus status) { securityService.setThreatStatus(threat, status); }
    public void whitelistIp(String ip) { securityService.whitelistIp(ip); }
    public void whitelistIp(String ip, String hostname, String reason) { securityService.whitelistIp(ip, hostname, reason); }
    public WhitelistManager getWhitelistManager() { return securityService.getWhitelistManager(); }

    public List<Threat> getThreatsForHost(String ip) {
        List<Threat> hostThreats = new ArrayList<>();
        if (ip == null) return hostThreats;
        for (Threat threat : securityService.getActiveThreats()) {
            if (ip.equals(threat.getSourceIp())) hostThreats.add(threat);
        }
        return hostThreats;
    }

    public Map<String, Integer> getTopRiskHosts() {
        Map<String, Integer> hostRisks = new LinkedHashMap<>();
        for (Threat threat : securityService.getActiveThreats()) {
            if (threat.getSourceIp() != null) {
                hostRisks.merge(threat.getSourceIp(), 1, Integer::sum);
            }
        }
        return hostRisks.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .limit(5)
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue, (e1, e2) -> e1, LinkedHashMap::new));
    }

    public int getTcpCount() { return statisticsService.getTcpPackets(); }
    public int getUdpCount() { return statisticsService.getUdpPackets(); }
    public int getDnsCount() { return statisticsService.getDnsPackets(); }
    public int getArpCount() { return statisticsService.getArpPackets(); }
    public int getHttpCount() { return statisticsService.getHttpPackets(); }
    public int getTlsCount() { return statisticsService.getTlsPackets(); }
    public int getQuicCount() { return statisticsService.getQuicPackets(); }
    public java.util.Map<String, Integer> getProtocolCounts() { return statisticsService.getProtocolCounts(); }
    public long getTotalBytes() { return statisticsService.getTotalBytes(); }
    public double getBytesPerSecond() { return statisticsService.getBytesPerSecond(); }

    public boolean isAIConfigured() { return aiEngine.isConfigured(); }

    public void reloadConfig() {
        ConfigLoader.reload();
        configureExternalAi();
    }

    public void generateDashboardInsights(Consumer<AIReport> callback) {
        if (!aiRequestInProgress.compareAndSet(false, true)) {
            logger.warn("Security intelligence generation already in progress, returning busy notice");
            if (callback != null) {
                Platform.runLater(() -> callback.accept(new AIReport("Analysis In Progress",
                        List.of(new AIInsight("Another AI analysis is already running. Please wait for it to finish.")))));
            }
            return;
        }
        aiExecutor.submit(() -> {
            try {
                AIReport report = DashboardInsightEngine.generate(aiEngine, analyticsService, securityService);
                Platform.runLater(() -> callback.accept(report));
            } catch (Exception e) {
                logger.error("Error generating dashboard insights", e);
                AIReport errorReport = new AIReport("Analysis Error", List.of(new AIInsight("Failed to generate insights: " + e.getMessage())));
                Platform.runLater(() -> callback.accept(errorReport));
            } finally {
                aiRequestInProgress.set(false);
            }
        });
    }

    public void generateHostInsights(String hostIp, Consumer<AIReport> callback) {
        if (!aiRequestInProgress.compareAndSet(false, true)) {
            logger.warn("Device intelligence generation already in progress, returning busy notice");
            if (callback != null) {
                Platform.runLater(() -> callback.accept(new AIReport("Analysis In Progress",
                        List.of(new AIInsight("Another AI analysis is already running. Please wait for it to finish.")))));
            }
            return;
        }
        aiExecutor.submit(() -> {
            try {
                AIReport report = HostInsightEngine.generate(aiEngine, analyticsService, securityService, hostIp);
                Platform.runLater(() -> callback.accept(report));
            } catch (Exception e) {
                logger.error("Error generating host insights for {}", hostIp, e);
                AIReport errorReport = new AIReport("Analysis Error", List.of(new AIInsight("Failed to generate host insights: " + e.getMessage())));
                Platform.runLater(() -> callback.accept(errorReport));
            } finally {
                aiRequestInProgress.set(false);
            }
        });
    }

    public void generateSecurityInsights(Consumer<AIReport> callback) {
        if (!aiRequestInProgress.compareAndSet(false, true)) {
            logger.warn("Security intelligence generation already in progress, returning busy notice");
            if (callback != null) {
                Platform.runLater(() -> callback.accept(new AIReport("Analysis In Progress",
                        List.of(new AIInsight("Another AI analysis is already running. Please wait for it to finish.")))));
            }
            return;
        }
        aiExecutor.submit(() -> {
            try {
                AIReport report = SecurityInsightEngine.generate(aiEngine, securityService, this);
                Platform.runLater(() -> callback.accept(report));
            } catch (Exception e) {
                logger.error("Error generating security insights", e);
                AIReport errorReport = new AIReport("Analysis Error", List.of(new AIInsight("Failed to generate security insights: " + e.getMessage())));
                Platform.runLater(() -> callback.accept(errorReport));
            } finally {
                aiRequestInProgress.set(false);
            }
        });
    }

    public void generateExecutiveReport(Consumer<AIReport> callback) {
        if (!aiRequestInProgress.compareAndSet(false, true)) {
            logger.warn("Report generation already in progress, returning busy notice");
            if (callback != null) {
                Platform.runLater(() -> callback.accept(new AIReport("Analysis In Progress",
                        List.of(new AIInsight("Another AI analysis is already running. Please wait for it to finish.")))));
            }
            return;
        }
        aiExecutor.submit(() -> {
            try {
                AIReport report = ReportInsightEngine.generate(aiEngine, analyticsService, securityService);
                Platform.runLater(() -> callback.accept(report));
            } catch (Exception e) {
                logger.error("Error generating executive report", e);
                AIReport errorReport = new AIReport("Analysis Error", List.of(new AIInsight("Failed to generate report: " + e.getMessage())));
                Platform.runLater(() -> callback.accept(errorReport));
            } finally {
                aiRequestInProgress.set(false);
            }
        });
    }

    public AIEngine getAiEngine() {
        return aiEngine;
    }

    public void identifyHostWithAI(HostStat host, java.util.function.Consumer<Boolean> onComplete) {
        if (host == null) {
            if (onComplete != null) onComplete.accept(false);
            return;
        }
        aiExecutor.submit(() -> {
            boolean success = false;
            try {
                AIOSIdentifier.IdentificationResult res = AIOSIdentifier.identify(aiEngine, host);
                if (res != null && res.os() != null && !res.os().isBlank() && !res.os().equalsIgnoreCase("Unknown")) {
                    Platform.runLater(() -> {
                        host.setOperatingSystem(res.os(), 3, "Groq AI: " + res.reasoning(), "Groq AI Analysis");
                        host.setOsConfidencePercent(res.confidencePercent());
                        host.setDeviceType(res.deviceType());
                        if (res.brand() != null && !res.brand().isBlank() && !res.brand().equals("-") && !res.brand().equalsIgnoreCase("Unknown")) {
                            host.setDeviceBrand(res.brand());
                        }
                        if (res.model() != null && !res.model().isBlank() && !res.model().equals("-") && !res.model().equalsIgnoreCase("Unknown")) {
                            host.setDeviceModel(res.model());
                        }
                        host.addOsEvidence("• Groq AI Inference: " + res.reasoning());
                    });
                    success = true;
                }
            } catch (Exception e) {
                logger.warn("AI host identification failed for {}", host.getIp(), e);
            } finally {
                final boolean finalSuccess = success;
                if (onComplete != null) {
                    Platform.runLater(() -> onComplete.accept(finalSuccess));
                }
            }
        });
    }

    public void startActiveDiscovery(java.util.function.Consumer<String> statusCallback) {
        if (!ConfigLoader.isActiveDiscoveryEnabled()) {
            if (statusCallback != null) {
                Platform.runLater(() -> statusCallback.accept("Active discovery is disabled. Enable it in Settings first."));
            }
            return;
        }
        String captureIp = activeInterfaceInfo != null ? activeInterfaceInfo.getIp() : null;
        if (captureIp == null || captureIp.isBlank() || captureIp.equals("-")) {
            List<HostStat> active = analyticsService.getActiveHosts();
            if (!active.isEmpty()) {
                captureIp = active.get(0).getIp();
            }
        }
        ActiveDiscoveryService.scanSubnet(captureIp, statusCallback);
        final String discoveryLocalIp = captureIp;

        List<HostStat> targets = analyticsService.getActiveHosts().stream()
                .filter(HostStat::isConfirmed)
                .filter(host -> !host.getIp().contains(":"))
                .filter(host -> com.tracix.utils.NetworkUtils.isDirectlyConnectedHost(host.getIp(), discoveryLocalIp))
                .collect(java.util.stream.Collectors.collectingAndThen(java.util.stream.Collectors.toList(),
                        hosts -> com.tracix.utils.LiveSort.topDescending(hosts, HostStat::getPacketCount, 64)));
        for (HostStat target : targets) {
            ActiveOsScanService.scanHost(target, discoveryLocalIp, statusCallback);
        }
    }

    private synchronized void startAutomaticDiscovery() {
        stopAutomaticDiscovery();
        if (!ConfigLoader.isActiveDiscoveryEnabled()) return;
        automaticScanTimes.clear();
        automaticDiscoveryCycles.set(0);

        automaticDiscoveryTask = discoveryScheduler.scheduleWithFixedDelay(() -> {
            if (!captureService.isCapturing()) return;
            try {
                int cycle = automaticDiscoveryCycles.incrementAndGet();
                String localIp = activeInterfaceInfo != null ? activeInterfaceInfo.getIp() : null;

                // Announce discovery immediately and then every five minutes.
                if (cycle == 1 || cycle % 20 == 0) {
                    ActiveDiscoveryService.scanSubnet(localIp, null);
                }

                long now = System.currentTimeMillis();
                long rescanAfter = TimeUnit.MINUTES.toMillis(15);
                List<HostStat> due = analyticsService.getActiveHosts().stream()
                        .filter(HostStat::isConfirmed)
                        .filter(host -> !host.getIp().contains(":"))
                        .filter(host -> com.tracix.utils.NetworkUtils.isDirectlyConnectedHost(host.getIp(), localIp))
                        .filter(host -> {
                            String key = automaticScanKey(host);
                            Long previous = automaticScanTimes.get(key);
                            return previous == null || now - previous >= rescanAfter;
                        })
                        .toList();
                com.tracix.utils.LiveSort.topDescending(due, HostStat::getPacketCount, 8)
                        .forEach(host -> {
                            automaticScanTimes.put(automaticScanKey(host), now);
                            ActiveOsScanService.scanHost(host, localIp, null);
                        });
            } catch (RuntimeException error) {
                logger.debug("Automatic device discovery cycle failed: {}", error.getMessage());
            }
        }, 2, 15, TimeUnit.SECONDS);
    }

    private static String automaticScanKey(HostStat host) {
        String mac = host.getMacAddress();
        return mac != null && !mac.isBlank() && !"-".equals(mac)
                ? "mac:" + mac.toUpperCase(Locale.ROOT)
                : "ip:" + host.getIp();
    }

    private synchronized void stopAutomaticDiscovery() {
        ScheduledFuture<?> task = automaticDiscoveryTask;
        automaticDiscoveryTask = null;
        if (task != null) task.cancel(false);
    }

    public void startActiveOsScan(HostStat host, java.util.function.Consumer<String> statusCallback) {
        if (!ConfigLoader.isActiveDiscoveryEnabled()) {
            if (statusCallback != null) Platform.runLater(() -> statusCallback.accept("Active scanning is disabled in Settings."));
            return;
        }
        String localIp = activeInterfaceInfo != null ? activeInterfaceInfo.getIp() : null;
        ActiveOsScanService.scanHost(host, localIp, message -> {
            if (statusCallback != null) Platform.runLater(() -> statusCallback.accept(message));
        });
    }

    public double getPacketsPerSecond() { return statisticsService.getPacketsPerSecond(); }

    private void setCaptureState(Label toolbarStatusLabel, StatusBarView statusBar, String state, String color) {
        toolbarStatusLabel.setText("● " + state.toUpperCase(Locale.ROOT));
        toolbarStatusLabel.setStyle("-fx-text-fill: " + color + "; -fx-font-weight: bold; -fx-font-size: 11px; -fx-background-color: rgba(15, 23, 42, 0.9); -fx-background-radius: 12px; -fx-border-color: " + color + "; -fx-border-radius: 12px; -fx-padding: 3 10 3 10;");
        statusBar.updateCaptureState(state, color);
    }

    private void showExportNotice(String title, String message) {
        Platform.runLater(() -> {
            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.setTitle(title);
            alert.setHeaderText(null);
            alert.setContentText(message);
            alert.showAndWait();
        });
    }

    public void exportPackets(ObservableList<CapturedPacket> packetList) {
        if (packetList == null || packetList.isEmpty()) {
            showExportNotice("Export Unavailable", "No packets have been captured yet. Please start a live capture or import a PCAP file first.");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Save PCAP File");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("PCAP Files", "*.pcap"));
        fileChooser.setInitialFileName("tracix_capture.pcap");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            File imported = this.importedPcapFile;
            boolean cleared = this.clearedSinceCapture;
            if (imported != null && imported.isFile() && !cleared) {
                ioExecutor.submit(() -> {
                    try {
                        java.nio.file.Files.copy(imported.toPath(), file.toPath(),
                                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    } catch (Exception e) {
                        logger.error("PCAP copy failed", e);
                        showExportNotice("Export Failed", "Failed to copy imported PCAP: " + e.getMessage());
                    }
                });
                return;
            }
            if (!cleared && sessionPacketArchive.getStoredPackets() > 0) {
                ioExecutor.submit(() -> {
                    if (!sessionPacketArchive.copySnapshot(file.toPath())) {
                        showExportNotice("Export Failed", "Failed to copy the complete session PCAP archive.");
                    }
                });
                return;
            }
            List<CapturedPacket> snapshot = new ArrayList<>(packetList);
            ioExecutor.submit(() -> {
                try {
                    ExportService.exportToPcap(file.getAbsolutePath(), snapshot);
                } catch (Exception e) {
                    logger.error("PCAP export failed", e);
                    showExportNotice("Export Failed", "Failed to export PCAP: " + e.getMessage());
                }
            });
        }
    }

    public void exportHostsToCsv() {
        List<HostStat> hosts = getActiveHosts();
        if (hosts == null || hosts.isEmpty()) {
            showExportNotice("Export Unavailable", "No network devices have been discovered yet. Please start a live capture or import a PCAP file first.");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Export Network Devices to CSV");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV Files", "*.csv"));
        fileChooser.setInitialFileName("tracix_hosts.csv");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            List<HostStat> snapshot = new ArrayList<>(hosts);
            ioExecutor.submit(() -> {
                try {
                    ExportService.exportHostsToCsv(file.getAbsolutePath(), snapshot);
                } catch (Exception e) {
                    logger.error("Hosts CSV export failed", e);
                    showExportNotice("Export Failed", "Failed to export hosts CSV: " + e.getMessage());
                }
            });
        }
    }

    public void exportFlowsToCsv() {
        List<Connection> flows = getActiveConnections();
        if (flows == null || flows.isEmpty()) {
            showExportNotice("Export Unavailable", "No active flows have been observed yet. Please start a live capture or import a PCAP file first.");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Export Active Flows to CSV");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV Files", "*.csv"));
        fileChooser.setInitialFileName("tracix_flows.csv");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            List<Connection> snapshot = new ArrayList<>(flows);
            ioExecutor.submit(() -> {
                try {
                    ExportService.exportFlowsToCsv(file.getAbsolutePath(), snapshot, this::getDomainForIp);
                } catch (Exception e) {
                    logger.error("Flows CSV export failed", e);
                    showExportNotice("Export Failed", "Failed to export flows CSV: " + e.getMessage());
                }
            });
        }
    }

    public void exportThreatsToJson() {
        List<Threat> threats = getActiveThreats();
        if (threats == null || threats.isEmpty()) {
            showExportNotice("Export Unavailable", "No security threats or incidents have been detected yet.");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Export Security Threats to JSON");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("JSON Files", "*.json"));
        fileChooser.setInitialFileName("tracix_threats.json");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            List<Threat> snapshot = new ArrayList<>(threats);
            ioExecutor.submit(() -> {
                try {
                    ExportService.exportThreatsToJson(file.getAbsolutePath(), snapshot);
                } catch (Exception e) {
                    logger.error("Threats JSON export failed", e);
                    showExportNotice("Export Failed", "Failed to export threats JSON: " + e.getMessage());
                }
            });
        }
    }

    public void exportExecutiveReportHtml(AIReport report) {
        if (report == null || report.getInsights().isEmpty()) {
            showExportNotice("Export Unavailable", "Please click 'Generate Security Assessment' first before exporting the HTML report.");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Export Network Security Assessment to HTML");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("HTML Files", "*.html"));
        fileChooser.setInitialFileName("tracix_security_assessment.html");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            String title = report.getTitle() != null ? report.getTitle() : "Network Security Assessment";
            List<AIInsight> insights = new ArrayList<>(report.getInsights());
            SecurityRiskReport riskReport = getRiskReport();
            List<Threat> threatsSnapshot = new ArrayList<>(getActiveThreats());
            List<HostStat> hostsSnapshot = new ArrayList<>(getActiveHosts());
            ioExecutor.submit(() -> {
                try {
                    ExportService.exportExecutiveReportHtml(
                            file.getAbsolutePath(),
                            title,
                            insights,
                            riskReport,
                            threatsSnapshot,
                            hostsSnapshot
                    );
                } catch (Exception e) {
                    logger.error("HTML report export failed", e);
                    showExportNotice("Export Failed", "Failed to export assessment HTML: " + e.getMessage());
                }
            });
        }
    }

    public long getDroppedByBackpressure() {
        return droppedByBackpressure.get();
    }

    public void shutdown() {
        stopAutomaticDiscovery();
        captureProcessorRunning = false;
        if (uiBatchTimeline != null) {
            uiBatchTimeline.stop();
        }
        Runnable blockingTeardown = () -> {
            captureService.stopCapture();
            sessionPacketArchive.close();
            processorExecutor.shutdown();
            ioExecutor.shutdown();
            aiExecutor.shutdown();
            discoveryScheduler.shutdownNow();
            try {
                if (!processorExecutor.awaitTermination(800, TimeUnit.MILLISECONDS)) {
                    processorExecutor.shutdownNow();
                }
                if (!ioExecutor.awaitTermination(800, TimeUnit.MILLISECONDS)) {
                    ioExecutor.shutdownNow();
                }
                if (!aiExecutor.awaitTermination(800, TimeUnit.MILLISECONDS)) {
                    aiExecutor.shutdownNow();
                }
            } catch (InterruptedException e) {
                processorExecutor.shutdownNow();
                ioExecutor.shutdownNow();
                aiExecutor.shutdownNow();
                Thread.currentThread().interrupt();
            }
            captureQueue.clear();
            uiPacketBuffer.clear();
        };
        if (Platform.isFxApplicationThread()) {
            Thread t = new Thread(blockingTeardown, "tracix-shutdown");
            t.setDaemon(true);
            t.start();
        } else {
            blockingTeardown.run();
        }
    }

    private void setCaptureButtons(Button startButton, Button stopButton, Button pauseButton, Button resumeButton, boolean capturing, boolean paused) {
        startButton.setDisable(capturing);
        stopButton.setDisable(!capturing);
        pauseButton.setDisable(!capturing || paused);
        resumeButton.setDisable(!capturing || !paused);
    }

    public SecurityService getSecurityService() { return securityService; }
    public StatisticsService getStatisticsService() { return statisticsService; }
    public AnalyticsService getAnalyticsService() { return analyticsService; }
    public CaptureService getCaptureService() { return captureService; }
}
