package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import com.tracix.service.NetworkService;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.namednumber.ArpOperation;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ArpSpoofDetector implements RuleEngine {

    private final ThreatEngine threatEngine;
    private static final int MAX_ARP_CACHE = 500;
    private volatile String pinnedGatewayIp;
    private volatile String pinnedGatewayMac;
    // LRU-bounded cache: IP -> MAC
    private final Map<String, String> arpCache = Collections.synchronizedMap(
            new LinkedHashMap<>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                    return size() > MAX_ARP_CACHE;
                }
            });

    public ArpSpoofDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        ArpPacket arp = packet.getRawPacket().get(ArpPacket.class);
        if (arp == null) return;

        ArpPacket.ArpHeader header = arp.getHeader();
        ArpOperation op = header.getOperation();
        String senderIp = header.getSrcProtocolAddr() != null ? header.getSrcProtocolAddr().getHostAddress() : "";
        String targetIp = header.getDstProtocolAddr() != null ? header.getDstProtocolAddr().getHostAddress() : "";
        String senderMac = header.getSrcHardwareAddr() != null ? header.getSrcHardwareAddr().toString() : "";
        if (senderIp.isEmpty() || senderMac.isEmpty()) return;

        boolean isReply = op.equals(ArpOperation.REPLY);
        boolean isGratuitousRequest = op.equals(ArpOperation.REQUEST) && senderIp.equals(targetIp);
        if (!isReply && !isGratuitousRequest) return;

        String gw = pinnedGatewayIp;
        if (gw == null) {
            gw = NetworkService.getDefaultGatewayIp();
            if (gw != null && !gw.isBlank()) {
                pinnedGatewayIp = gw;
            }
        }
        boolean isGateway = gw != null && gw.equals(senderIp);

        String knownMac = isGateway && pinnedGatewayMac != null ? pinnedGatewayMac : arpCache.get(senderIp);

        if (knownMac == null) {
            arpCache.put(senderIp, senderMac);
            if (isGateway) pinnedGatewayMac = senderMac;
        } else if (!knownMac.equalsIgnoreCase(senderMac)) {
            boolean isVirtualRouterMac = isVrrpOrHsrpMac(senderMac) || isVrrpOrHsrpMac(knownMac);
            ThreatLevel level = isVirtualRouterMac ? ThreatLevel.INFO : ThreatLevel.CRITICAL;
            String correlationKey = "ARP_SPOOF:" + senderIp;
            threatEngine.addThreat(new Threat(
                    ThreatType.ARP_SPOOF,
                    level,
                    senderIp,
                    (isGratuitousRequest ? "Gratuitous ARP Spoofing detected: IP " : "ARP Spoofing detected: IP ")
                            + senderIp + " changed MAC from " + knownMac + " to " + senderMac
                            + (isVirtualRouterMac ? " (VRRP/HSRP virtual MAC failover)" : ""),
                    Threat.getDefaultRemediation(ThreatType.ARP_SPOOF),
                    correlationKey,
                    packet
            ));

            // Keep the first pinned gateway MAC after a spoof alert unless it is a
            // legitimate VRRP/HSRP virtual router failover.
            if (!isGateway || isVirtualRouterMac) {
                arpCache.put(senderIp, senderMac);
                if (isGateway) pinnedGatewayMac = senderMac;
            }
        }
    }

    private static boolean isVrrpOrHsrpMac(String mac) {
        if (mac == null) return false;
        String lower = mac.toLowerCase(Locale.ROOT);
        return lower.startsWith("00:00:5e:00:01:") || lower.startsWith("00:00:0c:07:ac:");
    }

    public void clear() {
        arpCache.clear();
        pinnedGatewayMac = null;
    }
}