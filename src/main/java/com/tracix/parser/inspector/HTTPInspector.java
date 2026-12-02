package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

public class HTTPInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        TcpPacket tcp = rawPacket.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return null;

        byte[] payload = tcp.getPayload().getRawData();
        if (payload.length == 0) return null;

        String payloadStr = new String(payload, StandardCharsets.US_ASCII);

        // Check if it looks like an HTTP request or response
        if (payloadStr.startsWith("HTTP/") || payloadStr.startsWith("GET") ||
                payloadStr.startsWith("POST") || payloadStr.startsWith("PUT") ||
                payloadStr.startsWith("DELETE") || payloadStr.startsWith("HEAD")) {

            String[] lines = payloadStr.split("\r\n");
            if (lines.length > 0) {
                String firstLine = lines[0];
                if (firstLine.startsWith("HTTP/")) {
                    String[] parts = firstLine.split(" ", 3);
                    data.put("Type", "Response");
                    if (parts.length >= 2) data.put("Status Code", parts[1]);
                    if (parts.length >= 3) data.put("Status Text", parts[2]);
                } else {
                    String[] parts = firstLine.split(" ", 3);
                    data.put("Type", "Request");
                    if (parts.length >= 1) data.put("Method", parts[0]);
                    if (parts.length >= 2) data.put("URI", parts[1]);
                    if (parts.length >= 3) data.put("Version", parts[2]);
                }
            }

            for (String line : lines) {
                if (line.toLowerCase().startsWith("host:")) {
                    data.put("Host", line.substring(5).trim());
                    break;
                }
            }
            return data.isEmpty() ? null : data;
        }
        return null;
    }
}