package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.Packet;

import java.util.LinkedHashMap;
import java.util.Map;

public class EthernetInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {

        Packet packet = capturedPacket.getRawPacket();

        if (packet == null) {
            return null;
        }

        Map<String, String> data = new LinkedHashMap<>();

        EthernetPacket ethernet = packet.get(EthernetPacket.class);

        if (ethernet == null) {
            return null; // Not an Ethernet packet
        }

        EthernetPacket.EthernetHeader header = ethernet.getHeader();

        data.put("Destination MAC", header.getDstAddr().toString());
        data.put("Source MAC", header.getSrcAddr().toString());
        data.put("Type", header.getType().toString());

        return data;
    }
}