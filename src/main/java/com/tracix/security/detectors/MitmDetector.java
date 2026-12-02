package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.namednumber.ArpOperation;

import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class MitmDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_TRACKED_MACS = 500;
    // Maps MAC Address -> Set of IPs it claims to be
    private final Map<String, Set<String>> macIpMap = new ConcurrentHashMap<>();
    private final Set<String> alertedMacs = Collections.newSetFromMap(new ConcurrentHashMap<>());

    public MitmDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        ArpPacket arp = packet.getRawPacket().get(ArpPacket.class);
        if (arp == null) return;

        ArpPacket.ArpHeader header = arp.getHeader();
        if (header.getOperation().equals(ArpOperation.REPLY)) {
            String mac = header.getSrcHardwareAddr() != null ? header.getSrcHardwareAddr().toString() : "";
            String ip = header.getSrcProtocolAddr() != null ? header.getSrcProtocolAddr().getHostAddress() : "";
            if (mac.isEmpty() || ip.isEmpty()) return;

            if (macIpMap.size() >= MAX_TRACKED_MACS && !macIpMap.containsKey(mac)) {
                Iterator<String> it = macIpMap.keySet().iterator();
                int toRemove = 50;
                while (it.hasNext() && toRemove > 0) {
                    it.next();
                    it.remove();
                    toRemove--;
                }
            }

            Set<String> ips = macIpMap.computeIfAbsent(mac, k -> ConcurrentHashMap.newKeySet());
            ips.add(ip);

            // If one MAC claims to be more than 2 different IPs, it's almost certainly an ARP-based MITM
            if (ips.size() > 2 && alertedMacs.add(mac)) {
                String correlationKey = "MITM:" + mac;
                threatEngine.addThreat(new Threat(
                        ThreatType.MITM,
                        ThreatLevel.CRITICAL,
                        ip,
                        "MITM Attack detected: MAC " + mac + " is claiming to be " + ips.size() + " different IPs.",
                        Threat.getDefaultRemediation(ThreatType.MITM),
                        correlationKey,
                        packet
                ));
            }
        }
    }

    public void clear() {
        macIpMap.clear();
        alertedMacs.clear();
    }
}