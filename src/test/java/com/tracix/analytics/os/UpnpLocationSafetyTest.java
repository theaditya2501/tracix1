package com.tracix.analytics.os;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UpnpLocationSafetyTest {

    @Test
    void allowsPlainHttpMatchingLocalSenderIp() {
        assertTrue(OSIdentifier.isSafeUpnpLocation("http://192.168.1.50:1900/desc.xml", "192.168.1.50"));
    }

    @Test
    void rejectsNonHttpHostnamesLoopbackMulticastAndMismatchedSender() {
        assertFalse(OSIdentifier.isSafeUpnpLocation("https://192.168.1.50:1900/desc.xml", "192.168.1.50"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://evil.example.com/desc.xml", "192.168.1.50"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://127.0.0.1:8080/desc.xml", "127.0.0.1"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://169.254.1.10:80/desc.xml", "169.254.1.10"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://239.255.255.250:1900/desc.xml", "239.255.255.250"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://192.168.1.99:1900/desc.xml", "192.168.1.50"));
        assertFalse(OSIdentifier.isSafeUpnpLocation("http://8.8.8.8/desc.xml", "8.8.8.8"));
    }
}
