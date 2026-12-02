package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.TcpPacket;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class HttpWarningDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ALERTED_HOST_PAIRS = 500;
    private final Set<String> alertedHostPairs = new LinkedHashSet<>();

    public HttpWarningDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        TcpPacket tcp = packet.getRawPacket().get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return;

        int dstPort = tcp.getHeader().getDstPort().valueAsInt();
        int srcPort = tcp.getHeader().getSrcPort().valueAsInt();

        if (dstPort == 80 || srcPort == 80) {
            byte[] payload = tcp.getPayload().getRawData();
            if (payload != null && isHttpPayload(payload)) {
                String srcIp = packet.getSource();
                String dstIp = packet.getDestination();
                String hostPairKey = srcIp + "->" + dstIp;

                synchronized (alertedHostPairs) {
                    if (!alertedHostPairs.contains(hostPairKey)) {
                        enforceCapacity();
                        alertedHostPairs.add(hostPairKey);

                        String correlationKey = "INSECURE_HTTP:" + srcIp;
                        threatEngine.addThreat(new Threat(
                                ThreatType.INSECURE_HTTP,
                                ThreatLevel.LOW,
                                srcIp,
                                "Insecure unencrypted HTTP traffic observed between " + srcIp + " and " + dstIp + ". Sensitive data or credentials could be intercepted in cleartext.",
                                Threat.getDefaultRemediation(ThreatType.INSECURE_HTTP),
                                correlationKey,
                                packet
                        ));
                    }
                }
            }
        }
    }

    private void enforceCapacity() {
        if (alertedHostPairs.size() >= MAX_ALERTED_HOST_PAIRS) {
            int toRemove = 100;
            Iterator<String> it = alertedHostPairs.iterator();
            while (it.hasNext() && toRemove > 0) {
                it.next();
                it.remove();
                toRemove--;
            }
        }
    }

    private static boolean isHttpPayload(byte[] payload) {
        if (payload.length < 4) return false;
        // Zero-allocation byte prefix checks for HTTP request / response
        // "GET "
        if (payload[0] == 'G' && payload[1] == 'E' && payload[2] == 'T' && payload[3] == ' ') return true;
        // "POST "
        if (payload.length >= 5 && payload[0] == 'P' && payload[1] == 'O' && payload[2] == 'S' && payload[3] == 'T' && payload[4] == ' ') return true;
        // "HTTP/"
        if (payload.length >= 5 && payload[0] == 'H' && payload[1] == 'T' && payload[2] == 'T' && payload[3] == 'P' && payload[4] == '/') return true;
        // "HEAD"
        if (payload[0] == 'H' && payload[1] == 'E' && payload[2] == 'A' && payload[3] == 'D') return true;
        // "PUT "
        if (payload[0] == 'P' && payload[1] == 'U' && payload[2] == 'T' && payload[3] == ' ') return true;
        return false;
    }

    @Override
    public void clear() {
        synchronized (alertedHostPairs) {
            alertedHostPairs.clear();
        }
    }
}