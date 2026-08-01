package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

import java.util.LinkedHashMap;
import java.util.Map;

public class TCPInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        TcpPacket tcp = rawPacket.get(TcpPacket.class);
        if (tcp == null) return null; // Not a TCP packet

        TcpPacket.TcpHeader header = tcp.getHeader();

        data.put("Source Port", String.valueOf(header.getSrcPort().valueAsInt()));
        data.put("Destination Port", String.valueOf(header.getDstPort().valueAsInt()));
        data.put("Sequence Number", String.valueOf(header.getSequenceNumberAsLong()));
        data.put("Acknowledgment Number", String.valueOf(header.getAcknowledgmentNumberAsLong()));
        data.put("Header Length", header.getDataOffsetAsInt() * 4 + " bytes");
        data.put("Window Size", String.valueOf(header.getWindowAsInt()));
        data.put("Checksum", String.format("0x%04X", Short.toUnsignedInt(header.getChecksum())));
        data.put("Flags", getTcpFlags(header));

        return data;
    }

    private static String getTcpFlags(TcpPacket.TcpHeader header) {
        StringBuilder flags = new StringBuilder();

        if (header.getSyn()) flags.append("SYN, ");
        if (header.getAck()) flags.append("ACK, ");
        if (header.getFin()) flags.append("FIN, ");
        if (header.getRst()) flags.append("RST, ");
        if (header.getPsh()) flags.append("PSH, ");
        if (header.getUrg()) flags.append("URG, ");

        if (flags.length() == 0) {
            return "None";
        }

        // Remove trailing ", "
        flags.setLength(flags.length() - 2);
        return flags.toString();
    }
}