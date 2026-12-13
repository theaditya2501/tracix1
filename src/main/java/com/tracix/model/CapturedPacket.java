package com.tracix.model;

import org.pcap4j.packet.Packet;
import org.pcap4j.packet.factory.PacketFactories;
import org.pcap4j.packet.namednumber.DataLinkType;

public class CapturedPacket {

    private int number;
    private String time;
    private String source;
    private String sourcePort;
    private String destination;
    private String destinationPort;
    private String protocol;
    private String info;
    private int length;

    // The complete captured frame is always retained as bytes. The parsed pcap4j
    // object graph is several times larger, so after analysis it is released
    // (see compact()) and rebuilt on demand when a view needs it.
    private volatile Packet rawPacket;
    private final byte[] rawData;
    private final DataLinkType dataLinkType;
    private volatile java.lang.ref.SoftReference<Packet> reparsed;

    // Timestamp of capture
    private final java.time.Instant timestamp;

    public CapturedPacket(
            int number,
            String time,
            String source,
            String sourcePort,
            String destination,
            String destinationPort,
            String protocol,
            String info,
            int length,
            Packet rawPacket
    ) {
        this(number, time, source, sourcePort, destination, destinationPort, protocol, info, length, rawPacket, java.time.Instant.now());
    }

    public CapturedPacket(
            int number,
            String time,
            String source,
            String sourcePort,
            String destination,
            String destinationPort,
            String protocol,
            String info,
            int length,
            Packet rawPacket,
            java.time.Instant timestamp
    ) {
        this.number = number;
        this.time = time;
        this.source = source;
        this.sourcePort = sourcePort;
        this.destination = destination;
        this.destinationPort = destinationPort;
        this.protocol = protocol;
        this.info = info;
        this.length = length;
        this.rawPacket = rawPacket;
        this.dataLinkType = detectDataLinkType(rawPacket);
        this.rawData = dataLinkType != null ? safeRawData(rawPacket) : null;
        this.timestamp = timestamp != null ? timestamp : java.time.Instant.now();
    }

    private static byte[] safeRawData(Packet packet) {
        try {
            return packet.getRawData();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Link type of the outermost frame, or null if it can't be rebuilt from bytes. */
    private static DataLinkType detectDataLinkType(Packet packet) {
        if (packet == null) return null;
        Packet outer = packet instanceof org.pcap4j.core.PcapPacket pcap ? pcap.getPayload() : packet;
        if (outer instanceof org.pcap4j.packet.EthernetPacket) return DataLinkType.EN10MB;
        if (outer instanceof org.pcap4j.packet.BsdLoopbackPacket) return DataLinkType.NULL;
        if (outer instanceof org.pcap4j.packet.LinuxSllPacket) return DataLinkType.LINUX_SLL;
        if (outer instanceof org.pcap4j.packet.IpPacket) return DataLinkType.RAW;
        return null;
    }

    /**
     * Drops the parsed object graph and keeps only the raw frame bytes. Safe to
     * call at any time; {@link #getRawPacket()} transparently re-parses.
     */
    public void compact() {
        Packet parsed = rawPacket;
        if (parsed == null || rawData == null) return; // nothing to rebuild from: keep it
        reparsed = new java.lang.ref.SoftReference<>(parsed);
        rawPacket = null;
    }

    /** Raw bytes of the full captured frame, without parsing. */
    public byte[] getRawData() {
        if (rawData != null) return rawData;
        Packet parsed = rawPacket;
        return parsed != null ? safeRawData(parsed) : null;
    }

    public java.time.Instant getTimestamp() {
        return timestamp;
    }

    public int getNumber() {
        return number;
    }

    public String getTime() {
        return time;
    }

    public String getSource() {
        return source;
    }

    public String getSourcePort() {
        return sourcePort;
    }

    public String getDestination() {
        return destination;
    }

    public String getDestinationPort() {
        return destinationPort;
    }

    public String getProtocol() {
        return protocol;
    }

    public String getInfo() {
        return info;
    }

    public int getLength() {
        return length;
    }

    public Packet getRawPacket() {
        Packet parsed = rawPacket;
        if (parsed != null) return parsed;
        java.lang.ref.SoftReference<Packet> ref = reparsed;
        parsed = ref != null ? ref.get() : null;
        if (parsed != null) return parsed;
        if (rawData == null || dataLinkType == null) return null;
        try {
            parsed = PacketFactories.getFactory(Packet.class, DataLinkType.class)
                    .newInstance(rawData, 0, rawData.length, dataLinkType);
        } catch (Exception e) {
            return null;
        }
        reparsed = new java.lang.ref.SoftReference<>(parsed);
        return parsed;
    }

}