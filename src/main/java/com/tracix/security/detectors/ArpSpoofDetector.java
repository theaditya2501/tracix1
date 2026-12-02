package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.namednumber.ArpOperation;

import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ArpSpoofDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ARP_CACHE = 500;
    // Maps IP -> MAC
    private final Map<String, String> arpCache = new ConcurrentHashMap<>();

    public ArpSpoofDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        ArpPacket arp = packet.getRawPacket().get(ArpPacket.class);
        if (arp == null) return;

        ArpPacket.ArpHeader header = arp.getHeader();
        if (header.getOperation().equals(ArpOperation.REPLY)) {
            String senderIp = header.getSrcProtocolAddr() != null ? header.getSrcProtocolAddr().getHostAddress() : "";
            String senderMac = header.getSrcHardwareAddr() != null ? header.getSrcHardwareAddr().toString() : "";
            if (senderIp.isEmpty() || senderMac.isEmpty()) return;

            String knownMac = arpCache.get(senderIp);

            if (knownMac == null) {
                if (arpCache.size() >= MAX_ARP_CACHE) {
                    Iterator<String> it = arpCache.keySet().iterator();
                    int toRemove = 50;
                    while (it.hasNext() && toRemove > 0) {
                        it.next();
                        it.remove();
                        toRemove--;
                    }
                }
                arpCache.put(senderIp, senderMac);
            } else if (!knownMac.equalsIgnoreCase(senderMac)) {
                // CRITICAL: The IP changed its MAC address! This is an ARP Spoof.
                String correlationKey = "ARP_SPOOF:" + senderIp;
                threatEngine.addThreat(new Threat(
                        ThreatType.ARP_SPOOF,
                        ThreatLevel.CRITICAL,
                        senderIp,
                        "ARP Spoofing detected: IP " + senderIp + " changed MAC from " + knownMac + " to " + senderMac,
                        Threat.getDefaultRemediation(ThreatType.ARP_SPOOF),
                        correlationKey,
                        packet
                ));

                // Update cache to the new MAC to prevent spamming alerts
                arpCache.put(senderIp, senderMac);
            }
        }
    }

    public void clear() {
        arpCache.clear();
    }
}