package com.tracix.service;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class CapturePauseWindowTest {

    @Test
    void pauseIsJudgedByCaptureTimeNotReadTime() throws Exception {
        CaptureService service = new CaptureService();
        Instant beforePause = Instant.now();
        Thread.sleep(5);
        assertFalse(service.isInPausedInterval(beforePause), "never paused");

        service.pauseCapture();
        Thread.sleep(5);
        // A packet captured before Pause but read after it is still kept.
        assertFalse(service.isInPausedInterval(beforePause));
        assertTrue(service.isInPausedInterval(Instant.now()), "captured while paused");

        Instant whilePaused = Instant.now();
        Thread.sleep(5);
        service.resumeCapture();
        Thread.sleep(5);
        // Read after Resume but captured during the pause: still discarded.
        assertTrue(service.isInPausedInterval(whilePaused));
        assertFalse(service.isInPausedInterval(Instant.now()), "captured after resume");
    }
}
