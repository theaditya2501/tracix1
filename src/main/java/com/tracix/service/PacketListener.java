package com.tracix.service;

import org.pcap4j.packet.Packet;
import java.time.Instant;

public interface PacketListener {

    void onPacketCaptured(Packet packet);

    /** Timestamp-aware callback; existing functional-interface listeners remain compatible. */
    default void onPacketCaptured(Packet packet, Instant timestamp) {
        onPacketCaptured(packet);
    }

}
