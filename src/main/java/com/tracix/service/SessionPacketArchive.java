package com.tracix.service;

import org.pcap4j.core.PcapDumper;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.DataLinkType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lossless on-disk archive for a live capture session. The UI and analytics
 * pipeline may process packets asynchronously, but the raw packet is written
 * before it enters those queues.
 */
public final class SessionPacketArchive implements AutoCloseable {
    private static final Logger logger = LoggerFactory.getLogger(SessionPacketArchive.class);
    private static final DateTimeFormatter FILE_TIME = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS");

    private final AtomicLong storedPackets = new AtomicLong();
    private final AtomicLong writeFailures = new AtomicLong();
    private final Path captureDirectory;
    private PcapHandle deadHandle;
    private PcapDumper dumper;
    private Path sessionFile;
    private boolean sessionOpen;

    public SessionPacketArchive() {
        this(Path.of(System.getProperty("user.home"), ".tracix", "captures"));
    }

    SessionPacketArchive(Path captureDirectory) {
        this.captureDirectory = captureDirectory;
    }

    public synchronized boolean start() {
        close();
        storedPackets.set(0);
        writeFailures.set(0);
        sessionOpen = false;

        if (!com.tracix.ai.ConfigLoader.isArchiveEnabled()) {
            logger.info("Session packet archiving is disabled by configuration.");
            return false;
        }

        try {
            Files.createDirectories(captureDirectory);
            restrictToOwner(captureDirectory, true);
            // Make room for the new session before opening it so older archives
            // never accumulate without bound.
            pruneOldArchives(captureDirectory,
                    com.tracix.ai.ConfigLoader.getArchiveMaxFiles() - 1,
                    com.tracix.ai.ConfigLoader.getArchiveMaxBytes());
            sessionFile = captureDirectory.resolve("tracix-session-" + LocalDateTime.now().format(FILE_TIME) + ".pcap");
            sessionOpen = true;
            logger.info("Session packet archive prepared: {}", sessionFile);
            return true;
        } catch (Exception error) {
            logger.error("Unable to prepare the session packet archive", error);
            closeResources();
            sessionFile = null;
            sessionOpen = false;
            return false;
        }
    }

    public synchronized boolean append(Packet packet, Instant timestamp) {
        if (packet == null || !sessionOpen || sessionFile == null) return false;
        try {
            if (dumper == null) {
                DataLinkType linkType = com.tracix.model.CapturedPacket.detectDataLinkType(packet);
                if (linkType == null) linkType = DataLinkType.EN10MB;
                deadHandle = Pcaps.openDead(linkType, 65_536);
                dumper = deadHandle.dumpOpen(sessionFile.toString());
                restrictToOwner(sessionFile, false);
                logger.info("Session packet archive opened ({}): {}", linkType, sessionFile);
            }
            if (!dumper.isOpen()) return false;
            Instant ts = timestamp != null ? timestamp : Instant.now();
            dumper.dump(packet, Timestamp.from(ts));
            long count = storedPackets.incrementAndGet();
            if (count % 2000 == 0) dumper.flush();
            return true;
        } catch (Exception error) {
            writeFailures.incrementAndGet();
            logger.warn("Unable to archive captured packet: {}", error.getMessage());
            return false;
        }
    }

    private static void restrictToOwner(Path path, boolean isDirectory) {
        if (path == null || !Files.exists(path)) return;
        try {
            if (java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(
                        isDirectory ? "rwx------" : "rw-------"));
            } else {
                File f = path.toFile();
                f.setReadable(false, false);
                f.setWritable(false, false);
                f.setReadable(true, true);
                f.setWritable(true, true);
                if (isDirectory) {
                    f.setExecutable(false, false);
                    f.setExecutable(true, true);
                }
            }
        } catch (Exception e) {
            logger.debug("Could not apply owner-only permissions to {}: {}", path, e.getMessage());
        }
    }

    public synchronized boolean copySnapshot(Path destination) {
        if (sessionFile == null || destination == null || !Files.exists(sessionFile)) return false;
        try {
            if (dumper != null && dumper.isOpen()) dumper.flush();
            Files.copy(sessionFile, destination, StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (Exception error) {
            logger.error("Unable to copy session archive to {}", destination, error);
            return false;
        }
    }

    /**
     * Deletes the oldest {@code tracix-session-*.pcap} files in {@code directory}
     * until at most {@code maxFiles} remain and their combined size is at most
     * {@code maxBytes}. A negative {@code maxFiles} or non-positive
     * {@code maxBytes} disables that constraint.
     *
     * @return number of archives deleted
     */
    static int pruneOldArchives(Path directory, int maxFiles, long maxBytes) {
        if (directory == null || !Files.isDirectory(directory)) return 0;
        java.util.List<Path> archives;
        try (java.util.stream.Stream<Path> files = Files.list(directory)) {
            archives = files
                    .filter(Files::isRegularFile)
                    .filter(p -> {
                        String name = p.getFileName().toString();
                        return name.startsWith("tracix-session-") && name.endsWith(".pcap");
                    })
                    // Names embed a sortable timestamp: newest first.
                    .sorted(java.util.Comparator.comparing((Path p) -> p.getFileName().toString()).reversed())
                    .toList();
        } catch (Exception error) {
            logger.warn("Unable to list session archives for retention: {}", error.getMessage());
            return 0;
        }

        int deleted = 0;
        long keptBytes = 0;
        int kept = 0;
        for (Path archive : archives) {
            long size;
            try {
                size = Files.size(archive);
            } catch (Exception error) {
                size = 0;
            }
            boolean overCount = maxFiles >= 0 && kept >= maxFiles;
            boolean overSize = maxBytes > 0 && keptBytes + size > maxBytes;
            if (overCount || overSize) {
                try {
                    Files.deleteIfExists(archive);
                    deleted++;
                } catch (Exception error) {
                    logger.warn("Unable to delete old session archive {}: {}", archive, error.getMessage());
                }
            } else {
                kept++;
                keptBytes += size;
            }
        }
        if (deleted > 0) {
            logger.info("Session archive retention removed {} old capture file(s) from {}", deleted, directory);
        }
        return deleted;
    }

    public long getStoredPackets() {
        return storedPackets.get();
    }

    public long getWriteFailures() {
        return writeFailures.get();
    }

    public synchronized Path getSessionFile() {
        return sessionFile;
    }

    public synchronized boolean isAvailable() {
        return sessionFile != null && dumper != null && dumper.isOpen();
    }

    @Override
    public synchronized void close() {
        closeResources();
    }

    private void closeResources() {
        if (dumper != null) {
            try {
                if (dumper.isOpen()) dumper.flush();
            } catch (Exception error) {
                logger.debug("Unable to flush session archive: {}", error.getMessage());
            }
            try {
                dumper.close();
            } catch (Exception ignored) {
            }
            dumper = null;
        }
        if (deadHandle != null) {
            try {
                if (deadHandle.isOpen()) deadHandle.close();
            } catch (Exception ignored) {
            }
            deadHandle = null;
        }
    }
}
