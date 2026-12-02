package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

import java.util.LinkedHashMap;
import java.util.Map;

public class DNSInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        UdpPacket udp = rawPacket.get(UdpPacket.class);
        if (udp == null || udp.getPayload() == null) return null;

        int srcPort = udp.getHeader().getSrcPort().valueAsInt();
        int dstPort = udp.getHeader().getDstPort().valueAsInt();
        if (srcPort != 53 && dstPort != 53) return null;

        byte[] payload = udp.getPayload().getRawData();
        if (payload.length < 12) return null;

        try {
            boolean isResponse = (payload[2] & 0x80) != 0;
            data.put("Type", isResponse ? "Response" : "Query");

            int questionCount = ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF);
            int answerCount = ((payload[6] & 0xFF) << 8) | (payload[7] & 0xFF);
            data.put("Questions", String.valueOf(questionCount));
            data.put("Answers", String.valueOf(answerCount));

            // Extract domain from question section
            int ptr = 12;
            StringBuilder domain = new StringBuilder();
            for (int i = 0; i < questionCount; i++) {
                while (ptr < payload.length && payload[ptr] != 0) {
                    int labelLen = payload[ptr] & 0xFF;
                    if (labelLen == 0) break;
                    ptr++;
                    domain.append(new String(payload, ptr, labelLen)).append(".");
                    ptr += labelLen;
                }
                if (domain.length() > 0) {
                    domain.setLength(domain.length() - 1); // remove trailing dot
                }
                ptr += 5; // Skip null byte and QTYPE/QCLASS
                break; // Usually just 1 question
            }

            if (domain.length() > 0) {
                data.put("Domain", domain.toString());
            }

            return data.isEmpty() ? null : data;
        } catch (Exception e) {
            return null; // Malformed DNS
        }
    }
}