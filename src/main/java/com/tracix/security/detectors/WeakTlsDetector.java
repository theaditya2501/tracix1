package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.TcpPacket;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class WeakTlsDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ALERTED_IPS = 500;
    private final Set<String> alertedIps = new LinkedHashSet<>();

    public WeakTlsDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return;

        byte[] payload = tcp.getPayload().getRawData();
        String version = negotiatedVersionFromServerHello(payload);
        if (version == null) return;
        if (!"SSL 3.0".equals(version) && !"TLS 1.0".equals(version) && !"TLS 1.1".equals(version)) {
            return;
        }

        String serverIp = packet.getSource();
        String clientIp = packet.getDestination();
        String key = serverIp + "->" + clientIp + ":" + version;
        synchronized (alertedIps) {
            if (!alertedIps.contains(key)) {
                if (alertedIps.size() >= MAX_ALERTED_IPS) {
                    Iterator<String> it = alertedIps.iterator();
                    int toRemove = 50;
                    while (it.hasNext() && toRemove > 0) {
                        it.next();
                        it.remove();
                        toRemove--;
                    }
                }
                alertedIps.add(key);
                String correlationKey = "WEAK_TLS:" + serverIp + ":" + version;
                threatEngine.addThreat(new Threat(
                        ThreatType.WEAK_TLS,
                        ThreatLevel.MEDIUM,
                        serverIp,
                        "Weak TLS negotiated (" + version + ") by server " + serverIp + " with client " + clientIp + ". Vulnerable to cryptographic downgrade attacks.",
                        Threat.getDefaultRemediation(ThreatType.WEAK_TLS),
                        correlationKey,
                        packet
                ));
            }
        }
    }

    /**
     * Parses a TLS record containing a ServerHello handshake message and returns
     * the negotiated protocol version (e.g. "SSL 3.0", "TLS 1.0", "TLS 1.1",
     * "TLS 1.2", "TLS 1.3"), or null if the payload is not a ServerHello.
     */
    public static String negotiatedVersionFromServerHello(byte[] payload) {
        if (payload == null || payload.length < 44) return null;
        // Record header: ContentType 22 (Handshake), version 0x03xx
        if ((payload[0] & 0xFF) != 22 || (payload[1] & 0xFF) != 0x03) return null;
        // Handshake message: HandshakeType 2 (ServerHello)
        if ((payload[5] & 0xFF) != 2) return null;

        int hsLen = ((payload[6] & 0xFF) << 16) | ((payload[7] & 0xFF) << 8) | (payload[8] & 0xFF);
        int hsEnd = Math.min(payload.length, 9 + hsLen);
        if (hsEnd < 44) return null;

        int major = payload[9] & 0xFF;
        int minor = payload[10] & 0xFF;
        int negotiated = (major << 8) | minor;

        int offset = 9 + 2 + 32; // server_version (2) + random (32)
        if (offset >= hsEnd) return formatTlsVersion(negotiated);

        int sessionIdLen = payload[offset] & 0xFF;
        offset += 1 + sessionIdLen;
        offset += 2 + 1; // cipher_suite (2) + compression_method (1)

        if (offset + 2 <= hsEnd) {
            int extTotalLen = ((payload[offset] & 0xFF) << 8) | (payload[offset + 1] & 0xFF);
            offset += 2;
            int extEnd = Math.min(hsEnd, offset + extTotalLen);
            while (offset + 4 <= extEnd) {
                int extType = ((payload[offset] & 0xFF) << 8) | (payload[offset + 1] & 0xFF);
                int extLen = ((payload[offset + 2] & 0xFF) << 8) | (payload[offset + 3] & 0xFF);
                offset += 4;
                if (offset + extLen > extEnd) break;
                if (extType == 0x002B && extLen == 2) { // supported_versions
                    negotiated = ((payload[offset] & 0xFF) << 8) | (payload[offset + 1] & 0xFF);
                    break;
                }
                offset += extLen;
            }
        }

        return formatTlsVersion(negotiated);
    }

    private static String formatTlsVersion(int version) {
        return switch (version) {
            case 0x0300 -> "SSL 3.0";
            case 0x0301 -> "TLS 1.0";
            case 0x0302 -> "TLS 1.1";
            case 0x0303 -> "TLS 1.2";
            case 0x0304 -> "TLS 1.3";
            default -> null;
        };
    }

    @Override
    public void clear() {
        synchronized (alertedIps) {
            alertedIps.clear();
        }
    }
}