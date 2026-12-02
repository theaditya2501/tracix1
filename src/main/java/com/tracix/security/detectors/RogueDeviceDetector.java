package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.EthernetPacket;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class RogueDeviceDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_KNOWN_MACS = 1000;
    private final Set<String> knownMacs = new LinkedHashSet<>();

    public RogueDeviceDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        EthernetPacket eth = packet.getRawPacket().get(EthernetPacket.class);
        if (eth == null) return;

        String srcMac = eth.getHeader().getSrcAddr() != null ? eth.getHeader().getSrcAddr().toString() : "";

        // Ignore broadcast/multicast/invalid macs
        if (srcMac.isEmpty() || srcMac.equals("00:00:00:00:00:00") || srcMac.equals("ff:ff:ff:ff:ff:ff") || srcMac.startsWith("01:00:5e") || srcMac.startsWith("33:33")) {
            return;
        }

        synchronized (knownMacs) {
            if (knownMacs.size() >= MAX_KNOWN_MACS && !knownMacs.contains(srcMac)) {
                Iterator<String> it = knownMacs.iterator();
                int toRemove = 100;
                while (it.hasNext() && toRemove > 0) {
                    it.next();
                    it.remove();
                    toRemove--;
                }
            }

            if (knownMacs.add(srcMac)) {
                String correlationKey = "NEW_DEVICE:" + srcMac;
                threatEngine.addThreat(new Threat(
                        ThreatType.NEW_DEVICE,
                        ThreatLevel.INFO,
                        packet.getSource(),
                        "New Device Detected: MAC address " + srcMac + " joined the network.",
                        Threat.getDefaultRemediation(ThreatType.NEW_DEVICE),
                        correlationKey,
                        packet
                ));
            }
        }
    }

    public void clear() {
        synchronized (knownMacs) {
            knownMacs.clear();
        }
    }
}