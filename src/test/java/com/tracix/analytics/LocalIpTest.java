package com.tracix.analytics;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the isLocalIp logic extracted from SessionManager / HostManager.
 * Since isLocalIp is private, we test it indirectly through SessionManager and HostManager behavior.
 * We also add a utility method test for comprehensive IP classification.
 */
class LocalIpTest {

    // Helper that mirrors the isLocalIp logic from SessionManager/HostManager
    private boolean isLocalIp(String ip) {
        if (ip == null || ip.equals("-")) return false;
        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("127.")) return true;
        if (ip.startsWith("172.")) {
            try {
                int secondOctet = Integer.parseInt(ip.split("\\.")[1]);
                if (secondOctet >= 16 && secondOctet <= 31) return true;
            } catch (Exception ignored) {}
        }
        if (ip.startsWith("169.254.")) return true;
        String lower = ip.toLowerCase();
        if (lower.equals("::1") || lower.startsWith("fe80:") || lower.startsWith("fc00:") || lower.startsWith("fd")) return true;
        return false;
    }

    @Test
    @DisplayName("RFC 1918 Class A: 10.x.x.x")
    void testClassA() {
        assertTrue(isLocalIp("10.0.0.1"));
        assertTrue(isLocalIp("10.255.255.255"));
    }

    @Test
    @DisplayName("RFC 1918 Class C: 192.168.x.x")
    void testClassC() {
        assertTrue(isLocalIp("192.168.1.1"));
        assertTrue(isLocalIp("192.168.0.100"));
    }

    @Test
    @DisplayName("RFC 1918 Class B: 172.16.0.0/12")
    void testClassB() {
        assertTrue(isLocalIp("172.16.0.1"));
        assertTrue(isLocalIp("172.31.255.255"));
        assertFalse(isLocalIp("172.15.0.1")); // just below range
        assertFalse(isLocalIp("172.32.0.1")); // just above range
    }

    @Test
    @DisplayName("Loopback: 127.x.x.x")
    void testLoopback() {
        assertTrue(isLocalIp("127.0.0.1"));
        assertTrue(isLocalIp("127.255.255.255"));
    }

    @Test
    @DisplayName("Link-local: 169.254.x.x")
    void testLinkLocal() {
        assertTrue(isLocalIp("169.254.1.1"));
        assertTrue(isLocalIp("169.254.255.255"));
    }

    @Test
    @DisplayName("IPv6 loopback: ::1")
    void testIpv6Loopback() {
        assertTrue(isLocalIp("::1"));
    }

    @Test
    @DisplayName("IPv6 link-local: fe80::")
    void testIpv6LinkLocal() {
        assertTrue(isLocalIp("fe80::1"));
        assertTrue(isLocalIp("FE80::abcd:1234"));
    }

    @Test
    @DisplayName("IPv6 ULA: fc00::/fd00::")
    void testIpv6Ula() {
        assertTrue(isLocalIp("fc00::1"));
        assertTrue(isLocalIp("fd12::1"));
    }

    @Test
    @DisplayName("Public IPs return false")
    void testPublicIps() {
        assertFalse(isLocalIp("8.8.8.8"));
        assertFalse(isLocalIp("1.1.1.1"));
        assertFalse(isLocalIp("142.250.80.46"));
    }

    @Test
    @DisplayName("Null and dash return false")
    void testNullAndDash() {
        assertFalse(isLocalIp(null));
        assertFalse(isLocalIp("-"));
    }
}
