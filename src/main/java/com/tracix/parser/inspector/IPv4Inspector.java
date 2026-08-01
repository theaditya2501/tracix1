package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;

import java.util.LinkedHashMap;
import java.util.Map;

public class IPv4Inspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        IpV4Packet ipv4 = rawPacket.get(IpV4Packet.class);
        if (ipv4 == null) return null; // Not an IPv4 packet

        IpV4Packet.IpV4Header header = ipv4.getHeader();

        data.put("Version", String.valueOf(header.getVersion()));
        data.put("Header Length", header.getIhlAsInt() * 4 + " bytes");
        data.put("Total Length", header.getTotalLengthAsInt() + " bytes");
        data.put("TTL", String.valueOf(header.getTtlAsInt()));
        data.put("Protocol", header.getProtocol().toString());
        data.put("Source IP", header.getSrcAddr().getHostAddress());
        data.put("Destination IP", header.getDstAddr().getHostAddress());
        data.put("Checksum", String.format("0x%04X", Short.toUnsignedInt(header.getHeaderChecksum())));

        return data;
    }
}