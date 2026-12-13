package com.tracix.service;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.io.File;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Objects;
import java.util.function.BiConsumer;

/** Reads an offline capture while preserving each frame's original timestamp. */
public final class PcapReplayService {
    private PcapReplayService() {}

    public static long replay(File file, BiConsumer<Packet, Instant> consumer) throws Exception {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(consumer, "consumer");
        long count = 0;
        try (PcapHandle handle = Pcaps.openOffline(file.getAbsolutePath())) {
            Packet packet;
            while ((packet = handle.getNextPacket()) != null) {
                Timestamp ts = handle.getTimestamp();
                Instant timestamp = ts != null ? ts.toInstant() : Instant.now();
                consumer.accept(packet, timestamp);
                count++;
            }
        }
        return count;
    }
}
