package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.Packet;

import java.util.LinkedHashMap;
import java.util.Map;

public class ICMPInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        IcmpV4CommonPacket icmp = rawPacket.get(IcmpV4CommonPacket.class);
        if (icmp == null) return null; // Not an ICMP packet

        IcmpV4CommonPacket.IcmpV4CommonHeader header = icmp.getHeader();

        data.put("Type", header.getType().toString());
        data.put("Code", header.getCode().toString());
        data.put("Checksum", String.format("0x%04X", Short.toUnsignedInt(header.getChecksum())));

        return data;
    }
}