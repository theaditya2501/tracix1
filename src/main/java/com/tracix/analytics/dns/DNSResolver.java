package com.tracix.analytics.dns;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

import java.net.InetAddress;

public class DNSResolver {

    /**
     * Parses a DNS packet manually from raw bytes.
     * Returns a String array if it's a DNS Response: [resolvedIp, domainName]
     * Returns null if it's not a DNS response or not a Type A/AAAA record.
     */
    public static String[] extractResolution(CapturedPacket capturedPacket) {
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
            if (!isResponse) return null;

            int questionCount = ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF);
            int answerCount = ((payload[6] & 0xFF) << 8) | (payload[7] & 0xFF);
            if (answerCount == 0) return null;

            int ptr = 12;

            // Skip Questions
            for (int i = 0; i < questionCount; i++) {
                while (ptr < payload.length && payload[ptr] != 0) {
                    ptr += (payload[ptr] & 0xFF) + 1;
                }
                ptr += 5;
            }

            // Read Answers
            for (int i = 0; i < answerCount; i++) {
                if ((payload[ptr] & 0xC0) == 0xC0) {
                    ptr += 2;
                } else {
                    while (payload[ptr] != 0) {
                        ptr += (payload[ptr] & 0xFF) + 1;
                    }
                    ptr += 1;
                }

                int type = ((payload[ptr] & 0xFF) << 8) | (payload[ptr + 1] & 0xFF);
                ptr += 2; // TYPE
                ptr += 2; // CLASS
                ptr += 4; // TTL
                int rdLength = ((payload[ptr] & 0xFF) << 8) | (payload[ptr + 1] & 0xFF);
                ptr += 2; // RDLENGTH

                // Type 1 = A (IPv4), Type 28 = AAAA (IPv6)
                if ((type == 1 && rdLength == 4) || (type == 28 && rdLength == 16)) {
                    byte[] ipBytes = new byte[rdLength];
                    System.arraycopy(payload, ptr, ipBytes, 0, rdLength);
                    String resolvedIp = InetAddress.getByAddress(ipBytes).getHostAddress();

                    String domainName = extractDomainFromQuestion(payload, questionCount);
                    if (domainName != null) {
                        return new String[]{resolvedIp, domainName};
                    }
                }
                ptr += rdLength;
            }
        } catch (Exception e) {
            // Ignore malformed packets
        }
        return null;
    }

    private static String extractDomainFromQuestion(byte[] payload, int questionCount) {
        try {
            int ptr = 12;
            StringBuilder domain = new StringBuilder();
            for (int i = 0; i < questionCount; i++) {
                while (payload[ptr] != 0) {
                    int labelLen = payload[ptr] & 0xFF;
                    if (labelLen == 0) break;
                    ptr++;
                    domain.append(new String(payload, ptr, labelLen)).append(".");
                    ptr += labelLen;
                }
                if (domain.length() > 0) {
                    domain.setLength(domain.length() - 1);
                }
                return domain.toString();
            }
        } catch (Exception e) {
            // Ignore
        }
        return null;
    }
}