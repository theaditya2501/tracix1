package com.tracix.service;

import com.tracix.model.InterfaceInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class CaptureServiceTest {

    private CaptureService captureService;

    @BeforeEach
    void setUp() {
        captureService = new CaptureService();
    }

    @Test
    @DisplayName("CaptureMode defaults to STANDARD and can be switched to PROMISCUOUS")
    void testCaptureModeLifecycle() {
        assertEquals(CaptureMode.STANDARD, captureService.getCaptureMode());

        captureService.setCaptureMode(CaptureMode.PROMISCUOUS);
        assertEquals(CaptureMode.PROMISCUOUS, captureService.getCaptureMode());

        captureService.setCaptureMode(CaptureMode.STANDARD);
        assertEquals(CaptureMode.STANDARD, captureService.getCaptureMode());
    }

    @Test
    @DisplayName("Starting capture with null InterfaceInfo reports error callback gracefully")
    void testStartCaptureNullInterface() {
        AtomicReference<String> errorRef = new AtomicReference<>();
        boolean started = captureService.startCapture((InterfaceInfo) null, packet -> {}, errorRef::set);

        assertFalse(started);
        assertNotNull(errorRef.get());
        assertTrue(errorRef.get().contains("unavailable") || errorRef.get().contains("specified"));
        assertFalse(captureService.isCapturing());
    }

    @Test
    @DisplayName("Starting capture with non-existent interface name reports error callback gracefully")
    void testStartCaptureNonExistentInterface() throws InterruptedException {
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        AtomicReference<String> errorRef = new AtomicReference<>();
        boolean started = captureService.startCapture("NonExistent_Adapter_12345", packet -> {}, err -> {
            errorRef.set(err);
            latch.countDown();
        });

        assertTrue(started, "Capture thread should be started");
        assertTrue(latch.await(5, java.util.concurrent.TimeUnit.SECONDS), "Error callback should be invoked");
        assertNotNull(errorRef.get());
        assertTrue(errorRef.get().contains("unavailable") || errorRef.get().contains("NonExistent_Adapter_12345"));
        assertFalse(captureService.isCapturing());
    }

    @Test
    @DisplayName("Capture service reports initial paused state as false")
    void testPauseResumeState() {
        assertFalse(captureService.isCapturing());
        assertFalse(captureService.isPaused());

        // Stopping an inactive capture should be safe (no exceptions)
        assertDoesNotThrow(() -> captureService.stopCapture());
        assertFalse(captureService.isCapturing());
    }
}
