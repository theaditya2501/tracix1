package com.tracix.model;

import org.pcap4j.packet.Packet;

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

    // Store the complete captured packet
    private Packet rawPacket;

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
        this.timestamp = timestamp != null ? timestamp : java.time.Instant.now();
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
        return rawPacket;
    }

}