package com.tracix.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class SessionArchiveRetentionTest {

    @TempDir
    Path dir;

    private Path archive(String stamp, int bytes) throws Exception {
        Path p = dir.resolve("tracix-session-" + stamp + ".pcap");
        Files.write(p, new byte[bytes]);
        return p;
    }

    @Test
    void keepsNewestFilesUpToCountLimit() throws Exception {
        Path oldest = archive("20260101-000000-000", 10);
        Path middle = archive("20260102-000000-000", 10);
        Path newest = archive("20260103-000000-000", 10);
        Path unrelated = dir.resolve("notes.txt");
        Files.writeString(unrelated, "keep me");

        int deleted = SessionPacketArchive.pruneOldArchives(dir, 2, 0);

        assertEquals(1, deleted);
        assertFalse(Files.exists(oldest));
        assertTrue(Files.exists(middle));
        assertTrue(Files.exists(newest));
        assertTrue(Files.exists(unrelated), "non-archive files must never be touched");
    }

    @Test
    void enforcesTotalSizeLimit() throws Exception {
        Path oldest = archive("20260101-000000-000", 600);
        Path middle = archive("20260102-000000-000", 600);
        Path newest = archive("20260103-000000-000", 600);

        int deleted = SessionPacketArchive.pruneOldArchives(dir, -1, 1_300);

        assertEquals(1, deleted);
        assertFalse(Files.exists(oldest));
        assertTrue(Files.exists(middle));
        assertTrue(Files.exists(newest));
    }

    @Test
    void zeroCountRemovesAllArchives() throws Exception {
        archive("20260101-000000-000", 1);
        archive("20260102-000000-000", 1);

        assertEquals(2, SessionPacketArchive.pruneOldArchives(dir, 0, 0));
    }

    @Test
    void missingDirectoryIsHarmless() {
        assertEquals(0, SessionPacketArchive.pruneOldArchives(dir.resolve("absent"), 1, 1));
    }
}
