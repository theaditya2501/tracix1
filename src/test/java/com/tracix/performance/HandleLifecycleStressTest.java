package com.tracix.performance;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.tracix.model.InterfaceInfo;
import com.tracix.service.CaptureMode;
import com.tracix.service.CaptureService;
import com.tracix.service.NetworkService;
import com.tracix.startup.TrafficMonitor;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

public class HandleLifecycleStressTest {

    private ListAppender<ILoggingEvent> listAppender;
    private Logger pcapLogger;

    private static boolean fxAvailable = false;

    private static boolean hasDisplay() {
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        if (os.contains("win") || os.contains("mac")) return true;
        String display = System.getenv("DISPLAY");
        String wayland = System.getenv("WAYLAND_DISPLAY");
        return (display != null && !display.isBlank()) || (wayland != null && !wayland.isBlank());
    }

    @BeforeAll
    static void initJavaFX() {
        if (!hasDisplay()) return;
        try {
            Platform.startup(() -> {});
            fxAvailable = true;
        } catch (IllegalStateException alreadyStarted) {
            fxAvailable = true;
        } catch (Throwable ignored) {
            fxAvailable = false;
        }
    }

    @BeforeEach
    void setUp() {
        pcapLogger = (Logger) LoggerFactory.getLogger("org.pcap4j.core.PcapHandle");
        listAppender = new ListAppender<>();
        listAppender.start();
        pcapLogger.addAppender(listAppender);
    }

    @AfterEach
    void tearDown() {
        if (pcapLogger != null && listAppender != null) {
            pcapLogger.detachAppender(listAppender);
        }
    }

    private void assertNoAlreadyClosedWarnings() {
        for (ILoggingEvent event : listAppender.list) {
            if (event.getLevel().isGreaterOrEqual(Level.WARN)) {
                String msg = event.getFormattedMessage();
                assertFalse(msg.toLowerCase().contains("already closed"),
                        "Detected PcapHandle 'Already closed' warning: " + msg);
            }
        }
    }

    @Test
    @DisplayName("TrafficMonitor lifecycle stress test (10 rapid start/stop cycles)")
    void testTrafficMonitorRapidStartStop() throws InterruptedException {
        Assumptions.assumeTrue(fxAvailable, "Skipping JavaFX monitor test without display");
        NetworkService netService = new NetworkService();
        List<InterfaceInfo> ifaces = netService.getNetworkInterfaces();
        ObservableList<InterfaceInfo> obsList = FXCollections.observableArrayList(ifaces);

        TrafficMonitor monitor = new TrafficMonitor();

        for (int i = 0; i < 10; i++) {
            monitor.startMonitoring(obsList);
            Thread.sleep(100);
            monitor.stopMonitoring();
        }

        // Multiple calls to stopMonitoring must be completely idempotent
        assertDoesNotThrow(monitor::stopMonitoring);
        assertDoesNotThrow(monitor::stopMonitoring);

        // Verify all monitor threads have cleanly terminated
        Thread[] threads = new Thread[Thread.activeCount() + 10];
        int count = Thread.enumerate(threads);
        for (int i = 0; i < count; i++) {
            Thread t = threads[i];
            if (t != null && t.getName().startsWith("tracix-traffic-monitor-")) {
                t.join(1000);
                assertFalse(t.isAlive(), "Monitor thread " + t.getName() + " should be dead");
            }
        }

        assertNoAlreadyClosedWarnings();
    }

    @Test
    @DisplayName("CaptureService 10x START / STOP cycle test")
    void testCaptureServiceStartStop10Times() throws InterruptedException {
        NetworkService netService = new NetworkService();
        List<InterfaceInfo> ifaces = netService.getNetworkInterfaces();
        InterfaceInfo target = ifaces.stream()
                .filter(i -> i.isUp() && !"-".equals(i.getIp()))
                .findFirst().orElse(null);

        if (target == null && !ifaces.isEmpty()) {
            target = ifaces.get(0);
        }
        if (target == null) return; // Skip if no physical adapter present in environment

        CaptureService captureService = new CaptureService();
        AtomicInteger packetCounter = new AtomicInteger(0);

        for (int cycle = 1; cycle <= 10; cycle++) {
            boolean started = captureService.startCapture(
                    target,
                    packet -> packetCounter.incrementAndGet(),
                    err -> {}
            );
            assertTrue(started, "Capture should start on cycle " + cycle);
            assertTrue(captureService.isCapturing(), "Should report capturing on cycle " + cycle);

            Thread.sleep(150);

            captureService.stopCapture();
            assertFalse(captureService.isCapturing(), "Should report stopped on cycle " + cycle);

            // Idempotent stop
            assertDoesNotThrow(captureService::stopCapture);
        }

        assertNoAlreadyClosedWarnings();
    }

    @Test
    @DisplayName("CaptureService 5x START / PAUSE / RESUME / STOP cycle test")
    void testCaptureServicePauseResume5Times() throws InterruptedException {
        NetworkService netService = new NetworkService();
        List<InterfaceInfo> ifaces = netService.getNetworkInterfaces();
        InterfaceInfo target = ifaces.stream()
                .filter(i -> i.isUp() && !"-".equals(i.getIp()))
                .findFirst().orElse(null);

        if (target == null && !ifaces.isEmpty()) {
            target = ifaces.get(0);
        }
        if (target == null) return;

        CaptureService captureService = new CaptureService();

        for (int cycle = 1; cycle <= 5; cycle++) {
            boolean started = captureService.startCapture(
                    target,
                    packet -> {},
                    err -> {}
            );
            assertTrue(started, "Cycle " + cycle + " start failed");
            assertFalse(captureService.isPaused(), "Cycle " + cycle + " should not be paused initially");

            Thread.sleep(100);

            captureService.pauseCapture();
            assertTrue(captureService.isPaused(), "Cycle " + cycle + " should be paused");
            assertTrue(captureService.isCapturing(), "Cycle " + cycle + " should still be capturing while paused");

            Thread.sleep(50);

            captureService.resumeCapture();
            assertFalse(captureService.isPaused(), "Cycle " + cycle + " should be resumed");

            Thread.sleep(100);

            captureService.stopCapture();
            assertFalse(captureService.isCapturing(), "Cycle " + cycle + " should be stopped");
            assertFalse(captureService.isPaused(), "Cycle " + cycle + " paused state should reset");
        }

        assertNoAlreadyClosedWarnings();
    }

    @Test
    @DisplayName("Interface switching test (at least 5 interface switches)")
    void testInterfaceSwitching() throws InterruptedException {
        NetworkService netService = new NetworkService();
        List<InterfaceInfo> ifaces = netService.getNetworkInterfaces();
        if (ifaces.size() < 2) return; // Need at least two interfaces to test switching

        InterfaceInfo iface1 = ifaces.get(0);
        InterfaceInfo iface2 = ifaces.get(1);

        CaptureService captureService = new CaptureService();

        for (int cycle = 1; cycle <= 5; cycle++) {
            InterfaceInfo active = (cycle % 2 != 0) ? iface1 : iface2;
            assertTrue(captureService.startCapture(active, p -> {}, e -> {}));
            Thread.sleep(120);
            captureService.stopCapture();
            assertFalse(captureService.isCapturing());
        }

        assertNoAlreadyClosedWarnings();
    }

    @Test
    @DisplayName("Startup Telemetry to Capture transition (10 cycles)")
    void testStartupToCaptureTransition10Times() throws InterruptedException {
        NetworkService netService = new NetworkService();
        List<InterfaceInfo> ifaces = netService.getNetworkInterfaces();
        ObservableList<InterfaceInfo> obsList = FXCollections.observableArrayList(ifaces);
        InterfaceInfo target = ifaces.stream()
                .filter(i -> i.isUp() && !"-".equals(i.getIp()))
                .findFirst().orElse(null);
        if (target == null && !ifaces.isEmpty()) target = ifaces.get(0);
        if (target == null) return;

        TrafficMonitor monitor = new TrafficMonitor();
        CaptureService captureService = new CaptureService();

        for (int i = 0; i < 10; i++) {
            // 1. Startup telemetry begins
            monitor.startMonitoring(obsList);
            Thread.sleep(80);

            // 2. User selects adapter and triggers start
            monitor.stopMonitoring();

            // 3. Capture starts on the exact same adapter
            boolean started = captureService.startCapture(target, p -> {}, e -> {});
            assertTrue(started, "Capture should start in transition cycle " + i);
            Thread.sleep(100);

            captureService.stopCapture();
            assertFalse(captureService.isCapturing(), "Capture should stop in transition cycle " + i);
        }

        assertNoAlreadyClosedWarnings();
    }
}
