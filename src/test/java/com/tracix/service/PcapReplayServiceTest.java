package com.tracix.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pcap4j.core.PcapDumper;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.DataLinkType;

import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PcapReplayServiceTest {
    @TempDir Path tempDir;

    @Test
    void preservesOriginalFrameTimestampsDuringReplay() throws Exception {
        Path capture = tempDir.resolve("timestamped.pcap");
        List<Instant> expected = List.of(
                Instant.parse("2024-01-02T03:04:05.123456Z"),
                Instant.parse("2024-01-02T03:04:12.654321Z")
        );
        try (PcapHandle dead = Pcaps.openDead(DataLinkType.EN10MB, 65_536);
             PcapDumper dumper = dead.dumpOpen(capture.toString())) {
            for (Instant timestamp : expected) {
                dumper.dump(new UnknownPacket.Builder().rawData(new byte[60]).build(), Timestamp.from(timestamp));
            }
        }

        List<Instant> actual = new ArrayList<>();
        long count = PcapReplayService.replay(capture.toFile(), (packet, timestamp) -> actual.add(timestamp));

        assertEquals(2, count);
        assertEquals(expected, actual);
    }
}
