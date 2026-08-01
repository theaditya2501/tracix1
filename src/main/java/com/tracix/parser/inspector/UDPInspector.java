package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

import java.util.LinkedHashMap;
import java.util.Map;

public class UDPInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        UdpPacket udp = rawPacket.get(UdpPacket.class);
        if (udp == null) return null; // Not a UDP packet

        UdpPacket.UdpHeader header = udp.getHeader();

        data.put("Source Port", String.valueOf(header.getSrcPort().valueAsInt()));
        data.put("Destination Port", String.valueOf(header.getDstPort().valueAsInt()));
        data.put("Length", header.getLengthAsInt() + " bytes");
        data.put("Checksum", String.format("0x%04X", Short.toUnsignedInt(header.getChecksum())));

        return data;
    }
}