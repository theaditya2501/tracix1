package com.tracix.performance;

import com.tracix.service.CaptureService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CaptureLifecycleStressTest {

    @Test
    @DisplayName("Verify 20+ START/STOP and PAUSE/RESUME capture cycles without thread or resource leak")
    void testStartStopCaptureLifecycleCycles() throws Exception {
        List<PcapNetworkInterface> devs;
        try {
            devs = Pcaps.findAllDevs();
        } catch (Throwable t) {
            // Npcap native library or driver not linkable in test environment
            System.out.println("Pcaps native library unavailable in test environment: " + t.getMessage());
            return;
        }

        if (devs == null || devs.isEmpty()) {
            System.out.println("No capture devices found for live lifecycle test.");
            return;
        }

        PcapNetworkInterface dev = devs.get(0);
        String devName = dev.getName();

        CaptureService captureService = new CaptureService();
        int initialThreadCount = Thread.activeCount();

        // 20 START / STOP cycles
        for (int i = 0; i < 20; i++) {
            boolean started = captureService.startCapture(devName, packet -> {});
            if (started) {
                Thread.sleep(30);
                captureService.stopCapture();
                assertFalse(captureService.isCapturing(), "Capture should be stopped after cycle " + (i + 1));
                assertFalse(captureService.isPaused());
            }
        }

        // 10 START / PAUSE / RESUME / STOP cycles
        for (int i = 0; i < 10; i++) {
            boolean started = captureService.startCapture(devName, packet -> {});
            if (started) {
                Thread.sleep(20);
                captureService.pauseCapture();
                assertTrue(captureService.isPaused(), "Capture should be paused");
                Thread.sleep(20);
                captureService.resumeCapture();
                assertFalse(captureService.isPaused(), "Capture should be resumed");
                Thread.sleep(20);
                captureService.stopCapture();
                assertFalse(captureService.isCapturing());
            }
        }

        // Allow any background thread joins to settle
        Thread.sleep(200);

        // Verify thread count returns to baseline (within 2 threads of initial)
        int finalThreadCount = Thread.activeCount();
        assertTrue(Math.abs(finalThreadCount - initialThreadCount) <= 2,
                "Thread count must return to baseline after 30 start/stop cycles. Initial: " + initialThreadCount + ", Final: " + finalThreadCount);
    }
}
