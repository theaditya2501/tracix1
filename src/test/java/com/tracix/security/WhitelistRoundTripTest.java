package com.tracix.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class WhitelistRoundTripTest {

    @Test
    @DisplayName("Verify WhitelistManager save and reload round-trip with temporary and permanent entries")
    void testWhitelistSaveAndLoadRoundTrip(@TempDir Path tempDir) {
        File file = tempDir.resolve("whitelist.json").toFile();

        WhitelistManager manager1 = new WhitelistManager(file);
        assertEquals(0, manager1.getEntries().size());

        // Add permanent entry
        manager1.addEntry(WhitelistEntry.permanent("192.168.1.1", "Gateway Router", "Trusted infrastructure"));
        // Add temporary entry with 3600s TTL
        manager1.addEntry(WhitelistEntry.temporary("10.0.0.50", "Admin Workstation", "Authorized vulnerability scan", 3600));

        assertTrue(manager1.isWhitelisted("192.168.1.1"));
        assertTrue(manager1.isWhitelisted("10.0.0.50"));
        assertFalse(manager1.isWhitelisted("172.16.0.1"));

        // Instantiate a second manager pointing to the same file to verify deserialization
        WhitelistManager manager2 = new WhitelistManager(file);
        List<WhitelistEntry> loaded = manager2.getEntries();
        assertEquals(2, loaded.size());
        assertTrue(manager2.isWhitelisted("192.168.1.1"));
        assertTrue(manager2.isWhitelisted("10.0.0.50"));

        // Remove an entry and verify persistence
        manager2.removeEntry("10.0.0.50");
        assertFalse(manager2.isWhitelisted("10.0.0.50"));

        WhitelistManager manager3 = new WhitelistManager(file);
        assertEquals(1, manager3.getEntries().size());
        assertTrue(manager3.isWhitelisted("192.168.1.1"));
        assertFalse(manager3.isWhitelisted("10.0.0.50"));
    }

    @Test
    @DisplayName("Verify expired whitelist entries are automatically purged")
    void testWhitelistExpiredEntries(@TempDir Path tempDir) {
        File file = tempDir.resolve("whitelist-expired.json").toFile();

        WhitelistManager manager = new WhitelistManager(file);
        // Expired entry (expires in past)
        WhitelistEntry expired = new WhitelistEntry("192.168.1.99", "Old Test", "Expired test entry", null, System.currentTimeMillis() - 5000, true);

        manager.addEntry(expired);

        // Checking whitelist status should detect expiry and purge
        assertFalse(manager.isWhitelisted("192.168.1.99"));
        assertEquals(0, manager.getEntries().size());
    }
}
