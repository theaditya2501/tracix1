package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;

import java.util.LinkedHashMap;
import java.util.Map;

public class IPv6Inspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        IpV6Packet ipv6 = rawPacket.get(IpV6Packet.class);
        if (ipv6 == null) return null; // Not an IPv6 packet

        IpV6Packet.IpV6Header header = ipv6.getHeader();

        data.put("Version", String.valueOf(header.getVersion()));
        data.put("Traffic Class", String.valueOf(header.getTrafficClass()));
        data.put("Flow Label", String.valueOf(header.getFlowLabel()));
        data.put("Payload Length", header.getPayloadLengthAsInt() + " bytes");
        data.put("Next Header", header.getNextHeader().toString());
        data.put("Hop Limit", String.valueOf(header.getHopLimitAsInt()));
        data.put("Source IP", header.getSrcAddr().getHostAddress());
        data.put("Destination IP", header.getDstAddr().getHostAddress());

        return data;
    }
}