package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.Packet;

import java.util.LinkedHashMap;
import java.util.Map;

public class ARPInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        ArpPacket arp = rawPacket.get(ArpPacket.class);
        if (arp == null) return null; // Not an ARP packet

        ArpPacket.ArpHeader header = arp.getHeader();

        data.put("Operation", header.getOperation().toString());
        data.put("Sender MAC", header.getSrcHardwareAddr().toString());
        data.put("Sender IP", header.getSrcProtocolAddr().getHostAddress());
        data.put("Target MAC", header.getDstHardwareAddr().toString());
        data.put("Target IP", header.getDstProtocolAddr().getHostAddress());

        return data;
    }
}