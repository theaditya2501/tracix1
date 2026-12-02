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
        if (payload.length < 6) return;

        // TLS Record: Content Type 22 (Handshake)
        if (payload[0] == 22) {
            // Check TLS Version (Bytes 1 and 2)
            // 0x0301 = TLS 1.0, 0x0302 = TLS 1.1, 0x0303 = TLS 1.2/1.3
            if (payload[1] == 0x03 && (payload[2] == 0x01 || payload[2] == 0x02)) {
                String srcIp = packet.getSource();
                synchronized (alertedIps) {
                    if (!alertedIps.contains(srcIp)) {
                        if (alertedIps.size() >= MAX_ALERTED_IPS) {
                            Iterator<String> it = alertedIps.iterator();
                            int toRemove = 50;
                            while (it.hasNext() && toRemove > 0) {
                                it.next();
                                it.remove();
                                toRemove--;
                            }
                        }
                        alertedIps.add(srcIp);
                        String correlationKey = "WEAK_TLS:" + srcIp;
                        threatEngine.addThreat(new Threat(
                                ThreatType.WEAK_TLS,
                                ThreatLevel.MEDIUM,
                                srcIp,
                                "Weak TLS version (1.0 or 1.1) detected from host " + srcIp + ". Vulnerable to cryptographic downgrade attacks.",
                                Threat.getDefaultRemediation(ThreatType.WEAK_TLS),
                                correlationKey,
                                packet
                        ));
                    }
                }
            }
        }
    }

    @Override
    public void clear() {
        synchronized (alertedIps) {
            alertedIps.clear();
        }
    }
}