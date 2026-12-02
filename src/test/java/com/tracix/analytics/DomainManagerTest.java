package com.tracix.analytics;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import static org.junit.jupiter.api.Assertions.*;

class DomainManagerTest {

    private DomainManager manager;

    @BeforeEach
    void setUp() {
        manager = new DomainManager();
    }

    @Test
    @DisplayName("Add and retrieve domain resolution")
    void testAddAndGet() {
        manager.addResolution("142.250.80.46", "google.com");
        assertEquals("google.com", manager.getDomain("142.250.80.46"));
    }

    @Test
    @DisplayName("Unknown IP returns null")
    void testUnknownIp() {
        assertNull(manager.getDomain("1.2.3.4"));
    }

    @Test
    @DisplayName("Null/dash IP returns null")
    void testNullAndDash() {
        assertNull(manager.getDomain(null));
        assertNull(manager.getDomain("-"));
    }

    @Test
    @DisplayName("putIfAbsent does not overwrite existing")
    void testPutIfAbsent() {
        manager.addResolution("142.250.80.46", "google.com");
        manager.addResolution("142.250.80.46", "other.com");
        assertEquals("google.com", manager.getDomain("142.250.80.46"));
    }

    @Test
    @DisplayName("Empty/null arguments are ignored")
    void testInvalidArgs() {
        manager.addResolution(null, "test.com");
        manager.addResolution("1.2.3.4", null);
        manager.addResolution("", "test.com");
        manager.addResolution("1.2.3.4", "");
        assertNull(manager.getDomain("1.2.3.4"));
    }

    @Test
    @DisplayName("Clear removes all resolutions")
    void testClear() {
        manager.addResolution("8.8.8.8", "dns.google");
        manager.clear();
        assertNull(manager.getDomain("8.8.8.8"));
    }
}
